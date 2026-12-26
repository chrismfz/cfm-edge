<?php
// The PHP side of tests/fields.rs: what PHP registered, a word each, names and values in hex:
// g|p<name>=<value> of $_GET and $_POST (`*`: an array), f=<name> of each file sent with one.
$out = [];
foreach (['g' => $_GET, 'p' => $_POST] as $of => $all) {
    foreach ($all as $k => $v) {
        $out[] = $of . bin2hex((string)$k) . '=' . (is_string($v) ? bin2hex($v) : '*');
    }
}
$names = function ($v) use (&$names, &$out) {
    foreach (is_array($v) ? $v : [] as $x) $names($x);
    if (is_string($v) && $v !== '') $out[] = 'f=' . bin2hex($v);
};
foreach ($_FILES as $f) $names($f['name']);
echo implode(' ', $out);
