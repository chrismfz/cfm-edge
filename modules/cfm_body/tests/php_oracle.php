<?php
// The PHP side of tests/php_diff.rs: what PHP registered from the body.
// For each top-level key: post (strlen of a string value, -1 for an array)
// or file (the size of a single upload, -1 for an array, -2 for no file);
// marked: the keys whose name, value or uploaded file holds "<?php".
$out = ['post' => [], 'files' => [], 'marked' => []];
$mark = function ($k, $s) use (&$out) {
    if (stripos((string)$k, '<?php') !== false || stripos($s, '<?php') !== false) {
        $out['marked'][(string)$k] = 1;
    }
};
foreach ($_POST as $k => $v) {
    $out['post'][(string)$k] = is_string($v) ? strlen($v) : -1;
    $mark($k, serialize($v) . serialize(is_array($v) ? array_keys($v) : []));
}
foreach ($_FILES as $k => $f) {
    $s = serialize($f['name']) . serialize($f['type']) . serialize($f['full_path'] ?? '');
    foreach ((array)$f['tmp_name'] as $t) {
        if ($t !== '' && is_readable($t)) $s .= file_get_contents($t);
    }
    $mark($k, $s);
    if (is_array($f['name'])) { $out['files'][(string)$k] = -1; continue; }
    $out['files'][(string)$k] = $f['error'] === UPLOAD_ERR_OK ? $f['size'] : -2;
}
header('Content-Type: application/json');
echo json_encode(['post' => (object)$out['post'], 'files' => (object)$out['files'],
                  'marked' => (object)$out['marked']], JSON_INVALID_UTF8_SUBSTITUTE);
