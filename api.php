<?php
header('Content-Type: application/json');

// Only allow requests from our own domain
$allowed_origins = [
    'https://sayido.adian.digify.no',
    'http://sayido.adian.digify.no'
];
$origin = $_SERVER['HTTP_ORIGIN'] ?? '';
if (in_array($origin, $allowed_origins)) {
    header("Access-Control-Allow-Origin: $origin");
}
header('Access-Control-Allow-Methods: GET, POST, DELETE, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type, X-Admin-Key');

if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') { http_response_code(200); exit; }

// Admin key for protected operations (DELETE + full GET with phone numbers)
define('ADMIN_KEY', 'socutzz-admin-2024');

$file = __DIR__ . '/bookings.json';
if (!file_exists($file)) file_put_contents($file, '[]');

function readBookings($file) {
    return json_decode(file_get_contents($file), true) ?: [];
}
function writeBookings($file, $data) {
    file_put_contents($file, json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE), LOCK_EX);
}
function isAdmin() {
    return ($_SERVER['HTTP_X_ADMIN_KEY'] ?? '') === ADMIN_KEY;
}

// Rate limiting: max 10 POST requests per IP per hour
function checkRateLimit() {
    $ratefile = __DIR__ . '/ratelimit.json';
    $rates = file_exists($ratefile) ? json_decode(file_get_contents($ratefile), true) ?: [] : [];
    $ip = $_SERVER['REMOTE_ADDR'];
    $now = time();

    // Clean old entries
    foreach ($rates as $k => $v) {
        if ($v['expires'] < $now) unset($rates[$k]);
    }

    $key = md5($ip);
    if (isset($rates[$key]) && $rates[$key]['count'] >= 10) {
        return false;
    }

    if (!isset($rates[$key])) {
        $rates[$key] = ['count' => 1, 'expires' => $now + 3600];
    } else {
        $rates[$key]['count']++;
    }

    file_put_contents($ratefile, json_encode($rates), LOCK_EX);
    return true;
}

// Valid services
$valid_services = ['Voksenklipp', 'Barneklipp', 'Skjegg Klipp', 'Hairline'];

// Valid schedule
$schedule = [
    1 => ['15:00','15:30','16:00','16:30','17:00','17:30','18:00','18:30','19:00','19:30'],
    2 => ['15:00','15:30','16:00','16:30','17:00','17:30','18:00','18:30','19:00','19:30'],
    3 => ['16:00','16:30','17:00','17:30','18:00','18:30','19:00','19:30'],
    4 => ['14:30','15:00','15:30','16:00','16:30','17:00','17:30','18:00','18:30'],
    5 => ['14:30','15:00','15:30','16:00','16:30','17:00','17:30'],
    6 => ['13:00','13:30','14:00','14:30','15:00','15:30','16:00','16:30','17:00','17:30'],
    0 => ['13:00','13:30','14:00','14:30','15:00','15:30','16:00','16:30','17:00','17:30']
];

$method = $_SERVER['REQUEST_METHOD'];

// GET: Public gets only date+time+service (to check availability). Admin gets everything.
if ($method === 'GET') {
    $bookings = readBookings($file);
    if (isAdmin()) {
        echo json_encode($bookings);
    } else {
        // Public: only return date, time, service (no personal info)
        $public = array_map(function($b) {
            return ['date' => $b['date'], 'time' => $b['time'], 'service' => $b['service']];
        }, $bookings);
        echo json_encode(array_values($public));
    }
    exit;
}

// POST: Create booking (public, rate limited)
if ($method === 'POST') {
    if (!checkRateLimit()) {
        http_response_code(429);
        echo json_encode(['error' => 'For mange forespørsler. Prøv igjen senere.']);
        exit;
    }

    $input = json_decode(file_get_contents('php://input'), true);
    if (!$input || !isset($input['service'], $input['date'], $input['time'], $input['name'], $input['phone'])) {
        http_response_code(400);
        echo json_encode(['error' => 'Mangler felt']);
        exit;
    }

    // Validate service
    if (!in_array($input['service'], $valid_services)) {
        http_response_code(400);
        echo json_encode(['error' => 'Ugyldig tjeneste']);
        exit;
    }

    // Validate date format
    if (!preg_match('/^\d{4}-\d{2}-\d{2}$/', $input['date'])) {
        http_response_code(400);
        echo json_encode(['error' => 'Ugyldig datoformat']);
        exit;
    }

    // Validate date is not in the past
    $bookDate = strtotime($input['date']);
    if ($bookDate < strtotime('today')) {
        http_response_code(400);
        echo json_encode(['error' => 'Kan ikke booke i fortiden']);
        exit;
    }

    // Validate date is not more than 5 weeks ahead
    if ($bookDate > strtotime('+5 weeks')) {
        http_response_code(400);
        echo json_encode(['error' => 'Kan ikke booke mer enn 5 uker frem']);
        exit;
    }

    // Validate time slot exists for that day
    $dayOfWeek = (int)date('w', $bookDate);
    if (!isset($schedule[$dayOfWeek]) || !in_array($input['time'], $schedule[$dayOfWeek])) {
        http_response_code(400);
        echo json_encode(['error' => 'Ugyldig tidspunkt']);
        exit;
    }

    // Validate name (2-50 chars, no HTML)
    $name = trim(strip_tags($input['name']));
    if (strlen($name) < 2 || strlen($name) > 50) {
        http_response_code(400);
        echo json_encode(['error' => 'Ugyldig navn']);
        exit;
    }

    // Validate phone (8-15 digits)
    $phone = preg_replace('/[^0-9+]/', '', $input['phone']);
    if (strlen($phone) < 8 || strlen($phone) > 15) {
        http_response_code(400);
        echo json_encode(['error' => 'Ugyldig telefonnummer']);
        exit;
    }

    // Validate email (optional)
    $email = '';
    if (!empty($input['email'])) {
        $email = filter_var(trim($input['email']), FILTER_VALIDATE_EMAIL);
        if (!$email) {
            http_response_code(400);
            echo json_encode(['error' => 'Ugyldig e-postadresse']);
            exit;
        }
    }

    $bookings = readBookings($file);

    // Check if slot is taken
    foreach ($bookings as $b) {
        if ($b['date'] === $input['date'] && $b['time'] === $input['time']) {
            http_response_code(409);
            echo json_encode(['error' => 'Tiden er allerede booket']);
            exit;
        }
    }

    $booking = [
        'id' => bin2hex(random_bytes(8)),
        'service' => $input['service'],
        'date' => $input['date'],
        'time' => $input['time'],
        'name' => htmlspecialchars($name, ENT_QUOTES, 'UTF-8'),
        'phone' => $phone,
        'email' => $email,
        'created' => date('c')
    ];

    $bookings[] = $booking;
    writeBookings($file, $bookings);

    // Send confirmation email
    $dayNames = ['Søndag','Mandag','Tirsdag','Onsdag','Torsdag','Fredag','Lørdag'];
    $monthNames = ['januar','februar','mars','april','mai','juni','juli','august','september','oktober','november','desember'];
    $dateObj = new DateTime($input['date']);
    $dayName = $dayNames[(int)$dateObj->format('w')];
    $dayNum = $dateObj->format('j');
    $monthName = $monthNames[(int)$dateObj->format('n') - 1];
    $year = $dateObj->format('Y');

    $prices = ['Voksenklipp' => 150, 'Barneklipp' => 150, 'Skjegg Klipp' => 50, 'Hairline' => 50];
    $durations = ['Voksenklipp' => '30 min', 'Barneklipp' => '30 min', 'Skjegg Klipp' => '15 min', 'Hairline' => '10 min'];
    $price = $prices[$input['service']] ?? '';
    $duration = $durations[$input['service']] ?? '';

    $subject = "Bekreftelse: {$input['service']} - SOCUTZZ";
    $body = "
Hei {$name}!

Din time hos SOCUTZZ er bekreftet.

━━━━━━━━━━━━━━━━━━━━━━━
Tjeneste:  {$input['service']}
Dato:      {$dayName} {$dayNum}. {$monthName} {$year}
Tid:       {$input['time']}
Varighet:  {$duration}
Pris:      {$price} kr
━━━━━━━━━━━━━━━━━━━━━━━

Må du avbestille? Ta kontakt så snart som mulig.

Vi gleder oss til å se deg!

SOCUTZZ / Sayido Cutzz
https://sayido.adian.digify.no
";

    $headers = "From: SOCUTZZ <noreply@sayido.adian.digify.no>\r\n";
    $headers .= "Reply-To: noreply@sayido.adian.digify.no\r\n";
    $headers .= "Content-Type: text/plain; charset=UTF-8\r\n";

    if ($email) @mail($email, $subject, $body, $headers);

    // Return without personal info for public response
    echo json_encode(['id' => $booking['id'], 'service' => $booking['service'], 'date' => $booking['date'], 'time' => $booking['time']]);
    exit;
}

// DELETE: Admin only
if ($method === 'DELETE') {
    if (!isAdmin()) {
        http_response_code(403);
        echo json_encode(['error' => 'Ingen tilgang']);
        exit;
    }

    $input = json_decode(file_get_contents('php://input'), true);
    if (!$input || !isset($input['id'])) {
        http_response_code(400);
        echo json_encode(['error' => 'Mangler id']);
        exit;
    }

    // Validate ID format
    if (!preg_match('/^[a-f0-9]{16}$/', $input['id'])) {
        http_response_code(400);
        echo json_encode(['error' => 'Ugyldig id']);
        exit;
    }

    $bookings = readBookings($file);
    $bookings = array_values(array_filter($bookings, fn($b) => $b['id'] !== $input['id']));
    writeBookings($file, $bookings);

    echo json_encode(['success' => true]);
    exit;
}

http_response_code(405);
echo json_encode(['error' => 'Metode ikke tillatt']);
