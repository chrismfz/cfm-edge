<?php
/*
 * cfm-echo.php: a temporary test page. It answers JSON of the request PHP
 * received, and only to whoever holds the secret (k= in the URL). Everyone
 * else gets a 404 with an empty body. It stores nothing, logs nothing,
 * includes nothing and runs nothing. Remove it when the tests are over.
 *
 * Install: put the sha256 of the secret in place of the marker below
 * (see README.md). Until then the page answers 404 to everybody.
 * PHP 7.4 to 8.4.
 *
 * URL parameters, besides k:
 *   s=200|201|403|404|422|500   answer with this status
 *   w=1..5                      wait that many seconds first
 *   c=1                         set the cookie cfm_echo_test=1 (session, HttpOnly)
 *   r=1                         302 to this same page (without r)
 *   n=...                       ignored: a label for the access log
 */
const CFM_ECHO_SECRET_SHA256 = '@SECRET_SHA256@';
const CFM_ECHO_INLINE_MAX = 4096; // a longer value is shown as length + sha256

@ini_set('display_errors', '0');
@ini_set('log_errors', '0');
header_remove('X-Powered-By');
header('Cache-Control: no-store, private');

$k = isset($_GET['k']) && is_string($_GET['k']) ? $_GET['k'] : '';
if (strlen(CFM_ECHO_SECRET_SHA256) !== 64 || strlen($k) < 32
    || !hash_equals(CFM_ECHO_SECRET_SHA256, hash('sha256', $k))) {
    http_response_code(404);
    exit;
}

/** Never show the secret, wherever a proxy may have copied it. */
function echo_text(string $s): string
{
    return str_replace($GLOBALS['k'], '<secret>', $s);
}

/** A value as it is when short and valid UTF-8, otherwise its length and sha256. */
function echo_value(string $s)
{
    $clean = echo_text($s);
    if (strlen($s) <= CFM_ECHO_INLINE_MAX && preg_match('//u', $clean) === 1) {
        return $clean;
    }
    return ['bytes' => strlen($s), 'sha256' => hash('sha256', $s)];
}

/** $_GET / $_POST as a flat list of [name, value], in PHP's order. */
function echo_fields(array $in, string $prefix = ''): array
{
    $out = [];
    foreach ($in as $name => $value) {
        $full = $prefix === '' ? (string) $name : $prefix . '[' . $name . ']';
        if (is_array($value)) {
            $out = array_merge($out, echo_fields($value, $full));
        } else {
            $out[] = [echo_value($full), echo_value((string) $value)];
        }
    }
    return $out;
}

/** One entry of $_FILES, flattened when the field is an array (name="f[]"). */
function echo_files(string $field, $name, $type, $tmp, $error, $size): array
{
    if (is_array($name)) {
        $out = [];
        foreach ($name as $i => $unused) {
            $out = array_merge($out, echo_files(
                $field . '[' . $i . ']',
                $name[$i], $type[$i], $tmp[$i], $error[$i], $size[$i]
            ));
        }
        return $out;
    }
    $sha = null;
    if ($error === UPLOAD_ERR_OK && is_uploaded_file($tmp)) {
        $sha = hash_file('sha256', $tmp);
    }
    return [[
        'field' => echo_value($field),
        'name' => echo_value((string) $name),
        'type' => echo_value((string) $type),
        'size' => $size,
        'error' => $error,
        'sha256' => $sha,
    ]];
}

// The body as PHP hands it out. Empty for a multipart POST: PHP has parsed it.
$ctx = hash_init('sha256');
$inputBytes = 0;
$in = fopen('php://input', 'rb');
if ($in !== false) {
    while (!feof($in)) {
        $chunk = fread($in, 65536);
        if ($chunk === false || $chunk === '') {
            break;
        }
        $inputBytes += strlen($chunk);
        hash_update($ctx, $chunk);
    }
    fclose($in);
}
$inputSha = hash_final($ctx);

$headers = [];
foreach ($_SERVER as $name => $value) {
    if (!is_string($value)) {
        continue;
    }
    if (strncmp($name, 'HTTP_', 5) === 0) {
        $header = strtolower(str_replace('_', '-', substr($name, 5)));
    } elseif ($name === 'CONTENT_TYPE' || $name === 'CONTENT_LENGTH') {
        $header = strtolower(str_replace('_', '-', $name));
    } else {
        continue;
    }
    if ($header === 'cookie') {
        $names = [];
        foreach (explode(';', $value) as $pair) {
            $names[] = trim(explode('=', $pair, 2)[0]);
        }
        sort($names);
        $value = 'names only: ' . implode(', ', $names);
    } elseif ($header === 'authorization' || $header === 'proxy-authorization') {
        $value = '(present)';
    }
    $headers[$header] = echo_value($value);
}
ksort($headers);

$files = [];
foreach ($_FILES as $field => $f) {
    $files = array_merge($files, echo_files(
        (string) $field, $f['name'], $f['type'], $f['tmp_name'], $f['error'], $f['size']
    ));
}

$uri = isset($_SERVER['REQUEST_URI']) ? $_SERVER['REQUEST_URI'] : '';
$parts = explode('?', $uri, 2);
if (isset($parts[1])) {
    $keep = [];
    foreach (explode('&', $parts[1]) as $pair) {
        if (urldecode(explode('=', $pair, 2)[0]) !== 'k') {
            $keep[] = $pair;
        }
    }
    $uri = $parts[0] . ($keep ? '?' . implode('&', $keep) : '');
}

$get = $_GET;
unset($get['k']);
$server = static function (string $name) {
    return isset($_SERVER[$name]) ? echo_value((string) $_SERVER[$name]) : null;
};
$method = isset($_SERVER['REQUEST_METHOD']) ? $_SERVER['REQUEST_METHOD'] : '';

$body = json_encode([
    'cfm_echo' => 1,
    'method' => echo_value($method),
    'uri' => echo_value($uri),
    'protocol' => $server('SERVER_PROTOCOL'),
    'https' => $server('HTTPS'),
    'remote_addr' => $server('REMOTE_ADDR'),
    'content_length' => $server('CONTENT_LENGTH'),
    'transfer_encoding' => $server('HTTP_TRANSFER_ENCODING'),
    'get' => echo_fields($get),
    'post' => echo_fields($_POST),
    'files' => $files,
    'input_bytes' => $inputBytes,
    'input_sha256' => $inputSha,
    'headers' => (object) $headers,
    'limits' => [
        'post_max_size' => ini_get('post_max_size'),
        'upload_max_filesize' => ini_get('upload_max_filesize'),
    ],
], JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE
   | JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT);

$flag = static function (string $name): string {
    return isset($_GET[$name]) && is_string($_GET[$name]) ? $_GET[$name] : '';
};
$wait = $flag('w');
if (in_array($wait, ['1', '2', '3', '4', '5'], true)) {
    sleep((int) $wait);
}
$status = $flag('s');
http_response_code(in_array($status, ['200', '201', '403', '404', '422', '500'], true) ? (int) $status : 200);

header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');
header('X-Robots-Tag: noindex');
// For an answer without a body (HEAD): what arrived, in one line.
header('X-Cfm-Echo: input=' . $inputBytes . ' sha256=' . $inputSha);
if ($flag('c') === '1') {
    header('Set-Cookie: cfm_echo_test=1; Path=/; HttpOnly; SameSite=Lax');
}
if ($flag('r') === '1') {
    // Relative and made of our own name and secret only: it cannot lead elsewhere.
    header('Location: ' . rawurlencode(basename(__FILE__)) . '?k=' . rawurlencode($k) . '&n=redirected', true, 302);
}
echo $body;
