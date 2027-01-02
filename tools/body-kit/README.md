# Before / after kit for requests with a body

`cfm-echo.php` shows what PHP received, `scenarios.py` sends the requests,
`compare.py` compares two runs.

## Install the page

```sh
S=$(openssl rand -hex 32); (umask 077; echo "$S" > secret)
H=$(printf %s "$S" | sha256sum | cut -d' ' -f1)
sed "s/@SECRET_SHA256@/$H/" cfm-echo.php > /tmp/echo-ready.php
# copy it to the site's docroot as cfm-echo.php (any other *.php name works too),
# owned by the account's user, mode 644
```

Check: without `k=` it answers 404 with an empty body.

## Run

```sh
./scenarios.py https://site.example @secret before.json
#   switch the host, wait for the reload
./scenarios.py https://site.example @secret after.json
./compare.py before.json after.json
```

Make one more file before the switch and compare it with the first: it must say
"same: N of N", or the site itself changes its answers and that is noise to know.

`--only 'multi-*,keepalive'` picks scenarios, `--list` names them,
`--page /kit/` is for a page installed as `/kit/index.php`: the edge picks its
location by path, so a run on a `.php` path says nothing about `location /`,
where permalinks, `/?wc-ajax=` and `/wp-json/` go. Run both.
`--connect-ip` goes to one node or straight to the origin, `--insecure` accepts
a self-signed certificate.

Run it from a machine with a direct connection. Through a proxy that opens TLS
(a Claude cloud session has one) the site gets the proxy's request, not ours.

## Remove the page

Delete the file from the docroot, and the `secret` file. The page keeps nothing
else. The secret is in the URL, so it stays in the access logs until they
rotate: never reuse it.
