<?php
// The PHP side of tests/php_diff.rs: what PHP registered from the body.
// For each top-level key: post (strlen of a string value, -1 for an array)
// or file (the size of a single upload, -1 for an array, -2 for no file).
$out = ['post' => [], 'files' => []];
foreach ($_POST as $k => $v) {
    $out['post'][(string)$k] = is_string($v) ? strlen($v) : -1;
}
foreach ($_FILES as $k => $f) {
    if (is_array($f['name'])) { $out['files'][(string)$k] = -1; continue; }
    $out['files'][(string)$k] = $f['error'] === UPLOAD_ERR_OK ? $f['size'] : -2;
}
header('Content-Type: application/json');
echo json_encode(['post' => (object)$out['post'], 'files' => (object)$out['files']], JSON_INVALID_UTF8_SUBSTITUTE);
