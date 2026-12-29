# Third-party notices

Kaya is released under the [MIT Licence](LICENSE). It also includes the
third-party work listed here, which keeps its own licence. The Kaya image contains
this file, Kaya's licence and every licence named below.

## Bundled with Kaya's web interface

These files are unmodified copies of the published versions. Their licences are in the
same folder under `app/static/vendor/`.

| Component | Version and source | Licence |
| --- | --- | --- |
| Apache Guacamole client (`guacamole/`) | 1.5.0, from npm package [`guacamole-common-js`](https://www.npmjs.com/package/guacamole-common-js/v/1.5.0), a community build of the Apache source | Apache 2.0: [licence](app/static/vendor/guacamole/LICENSE), [notice](app/static/vendor/guacamole/NOTICE) |
| Apache ECharts (`echarts/`) | [6.1.0](app/static/vendor/echarts/VERSION) | Apache 2.0: [licence](app/static/vendor/echarts/LICENSE), [notice](app/static/vendor/echarts/NOTICE) |
| xterm.js (`xterm/xterm.js`, `xterm.css`) | 5.5.0, from npm package `@xterm/xterm` | [MIT](app/static/vendor/xterm/LICENSE) |
| xterm.js fit add-on (`xterm/addon-fit.js`) | 0.10.0, from npm package `@xterm/addon-fit` | [MIT](app/static/vendor/xterm/LICENSE) |
| highlight.js (`highlight/`) | 11.13.0 | [BSD 3-Clause](app/static/vendor/highlight/LICENSE) |
| Lucide icons (`lucide/`, copied into Kaya's templates) | See the licence file | [ISC, with parts under MIT](app/static/vendor/lucide/LICENSE) |
| Inter (`fonts/inter/`) | Latin subsets, from Fontsource | [SIL Open Font License 1.1](app/static/vendor/fonts/inter/OFL.txt) |
| IBM Plex (`fonts/ibm-plex/`) | Sans 1.1.0 and Mono 1.1.0, from the `@ibm` npm packages | [SIL Open Font License 1.1](app/static/vendor/fonts/ibm-plex/OFL.txt) |
| CaskaydiaCove Nerd Font Mono (`fonts/`) | Nerd Fonts [3.4.0](https://github.com/ryanoasis/nerd-fonts/releases/tag/v3.4.0), a modified version of Microsoft's Cascadia Code | [SIL Open Font License 1.1](app/static/vendor/fonts/CaskaydiaCove-LICENSE.txt) |

The Nerd Font also contains icons from Codicons and Font Awesome (CC BY 4.0), Material
Design Icons (Apache 2.0), Weather Icons and Pomicons (SIL OFL 1.1), Devicons, Font
Awesome Extension, IEC Power Symbols, Octicons, Powerline Extra Symbols and Seti-UI
(MIT), Powerline Symbols and Font Logos. Nerd Fonts lists their sources and licences in
its [licence audit](https://github.com/ryanoasis/nerd-fonts/blob/v3.4.0/license-audit.md).

## Remote Manager

The SSH service follows the design of [Termix](https://github.com/Termix-SSH/Termix),
Copyright 2025 Luke Gustafson, Apache 2.0. See the
[Remote Manager notice](docs/remote-manager-third-party.md). The full Apache 2.0 text is
at the start of the [Guacamole licence file](app/static/vendor/guacamole/LICENSE).

## Inside the Kaya image

| Component | Where its licence is in the image |
| --- | --- |
| Python packages | Each package's `.dist-info` folder in `/usr/local/lib/python3.12/site-packages/` |
| Node.js packages | Each package's folder in `/app/node_modules/` |
| Python | `/usr/local/lib/python3.12/LICENSE.txt` |
| Node.js and the libraries built into it | `/app/licenses/node/LICENSE` |
| Debian packages | `/usr/share/doc/<package>/copyright` |

Some Debian packages, including FFmpeg and x264, use the GNU GPL or LGPL. Kaya installs
Debian's packages unmodified and runs them as separate programs. Their source code is
available from Debian: use `apt-get source <package>`, or
[snapshot.debian.org](https://snapshot.debian.org/) for an exact older version.

`psycopg` is under the LGPL 3.0. `certifi`, `pywebpush` and `py-vapid` are under the
MPL 2.0. All four are unmodified, and their source is on [PyPI](https://pypi.org/).

## Separate images

Kaya's Compose file downloads the official `postgres` and `guacamole/guacd` images from
their publishers. Kaya does not change or republish them.

## Vulnerability data

Kaya installations download this data directly from its publishers. No Kaya image
contains it. The sources and their terms are in the
[Vulnerability Intelligence guide](docs/modules/vulnerability-intelligence.md#sources-and-licences).
The repository has short CVE, CISA and Ubuntu excerpts for tests, described in
[their README](tests/fixtures/vulnerability/README.md).
