# vclient-web — build, test and install

## Requirements

- Node.js 18.18 or newer.
- npm 9 or newer.
- VC — VPNClient 0.3.0 or newer running on the same computer.

## Install the release package

Download the `vclient-web-0.4.2.tgz` file from the VC GitHub Release and run:

```bash
npm install --global ./vclient-web-0.4.2.tgz
vclient-web --help
```

## Build from this repository

From the repository root:

```bash
npm install --prefix packages/vclient-web
npm test --prefix packages/vclient-web
npm pack ./packages/vclient-web --pack-destination ./dist
```

The generated package is an npm tarball. It can be installed from disk with `npm install --global ./dist/vclient-web-0.4.2.tgz`.

## Runtime setup

1. Start VC.
2. Open Settings → Web panel and enable browser access, or run `vclient.exe web`.
3. Run `vclient-web status` to verify authenticated communication with the local panel.
4. Use `vclient-web --help` for the supported commands.

VC stores a random access key in its bootstrap directory. The package discovers the file automatically from `APPDATA` on Windows or `HOME/.config` on other platforms. Do not copy this file into a repository, terminal transcript or support request.
