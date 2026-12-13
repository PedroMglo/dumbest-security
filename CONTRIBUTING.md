# Contributing

Use synthetic fixtures only. Do not commit .env files, password databases, private keys, local catalogs, scan outputs or personal filesystem paths. Add regression tests and document coverage limits. Never add implicit network verification, automatic unlock, or file modification to discovery. Prefer small evidence-backed changes; cross-reference the issue and document any change to trust boundaries. Run python3 -m unittest discover -s tests -v locally.
