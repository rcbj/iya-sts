# CLAUDE.md

**Not part of the service.** A c-icap adapter that puts ClamAV behind ICAP, for
`common/malware_scan.ts`. Off by default (`STS_ICAP_SCALE=0`); users with another
antivirus product point `malwareScan.url` at its ICAP service and never run this.

**c-icap must not start before clamd answers.** At load `clamd_mod` asks clamd for
its version. If that fails it logs *Registry 'virus_scan::engines' does not
exist!* and c-icap then answers **204 to every file** for as long as it runs, so
everything looks clean. `start.sh` waits for a PONG.

**It talks to clamd over the Unix socket, on the `clamd-socket` volume.** Over TCP
`clamd_mod` sends clamd a file PATH, which does not exist in the other container
(*File path check failure*, ICAP 500). Over the socket it passes the open file
descriptor. The volume is mounted over `/tmp` in `clamav` because that image's
own start script waits for `/tmp/clamd.sock`.

All of this was found only by sending EICAR through a real stack. A stand-in ICAP
service in `tests/malware_scan.js` cannot show it, which is why
`MalwareScan.test()` requires EICAR to be flagged.

**c-icap, `libicapapi5` and `libc-icap-mod-virus-scan` are pinned** (#2220) to
Debian bookworm's versions, as build arguments in the `Dockerfile`. When a
bookworm security update replaces one, the build fails at `apt-get install`
naming it: move the pin then (the Dockerfile says how). The daily image scan
(`.github/workflows/dependency-windows.yml`) builds and scans this image and
the ClamAV image at the tag `docker-compose.yml` names.

**The install is an `-apt` stage, `icap-apt` (#2854, phase 4)**, published as
`apt/icap-clamav` on the ghcr.io mirror (`.github/apt-images.txt`;
`tests/CLAUDE.md`, *THE apt STAGES*). The pins are ARGs of that stage, so a
moved pin is a new tag. **Nothing in CI takes that image yet, on purpose**:
`docker compose build` passes no `STS_APT_ICAP_CLAMAV` and installs in-line,
and so does the daily scan, which has to see the packages Debian serves
TODAY (a prebuilt image holds them as of its base's last refresh, and would
both show a fixed advisory as open and hide a pin bookworm has replaced).
A build that wants it passes `dependency-images.sh all build-flags
icap-clamav/Dockerfile`.
