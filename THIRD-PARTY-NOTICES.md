# Third-party components (all permissive licenses)

The Software is built on the following open-source packages. Each remains under its own license; keep these notices if you redistribute any of them. Full license texts ship with each package (`pip show -f <name>`) and at the projects' repositories.

| Package | Version tested | License |
|---|---|---|
| Flask | 3.1.3 | BSD-3-Clause |
| Werkzeug | 3.1.9 | BSD-3-Clause |
| Jinja2 | 3.1.6 | BSD-3-Clause |
| MarkupSafe | 3.0.4 | BSD-3-Clause |
| itsdangerous | 2.2.0 | BSD-3-Clause |
| click | 8.5.1 | BSD-3-Clause |
| blinker | 1.9.0 | MIT |
| cryptography | 51.0.1 | Apache-2.0 OR BSD-3-Clause |
| cffi | 2.1.1 | MIT-0 |
| pycparser | 3.12 | BSD-3-Clause |

`run.sh` installs these from PyPI on the customer's machine; they are not bundled. If you ever ship a bundle (installer, container or `.venv`), include each package's license file in it.
