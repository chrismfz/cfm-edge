<?php
// The PHP side of tests/odd_uploads.rs: each file PHP stored, a word each: its name, its type
// and its bytes, in hex.
$out = [];
$each = function ($n, $t, $f) use (&$each, &$out) {
    if (is_array($f)) {
        foreach ($f as $k => $x) $each($n[$k] ?? '', $t[$k] ?? '', $x);
    } elseif ($f !== '' && is_readable($f)) {
        $out[] = bin2hex($n) . '=' . bin2hex($t) . '=' . bin2hex(file_get_contents($f));
    }
};
foreach ($_FILES as $f) $each($f['name'], $f['type'], $f['tmp_name']);
echo implode(' ', $out);
