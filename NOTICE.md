# Third-party components and data

OMDM is MIT-licensed (see `LICENSE`). It builds on, runs next to, or uses data from the following projects.
Their licences apply to their parts.

| Component | Used for | Licence |
|---|---|---|
| [NanoMDM](https://github.com/micromdm/nanomdm) (Docker image `ghcr.io/micromdm/nanomdm`) | Apple MDM protocol server | MIT |
| [micromdm/scep](https://github.com/micromdm/scep) (built from source in `scep/`) | SCEP certificate server for Apple devices | MIT |
| NanoMDM test data | `tests/fixtures/*.json` (example device "Fruit") | MIT |
| [apple/device-management](https://github.com/apple/device-management) | `app/mdmapp/restrictions.json` is generated from it (`tools/gen_restrictions.py`) | MIT, Copyright Apple Inc. |
| [Fleet](https://github.com/fleetdm/fleet) (`server/mdm/microsoft`, `server/service/microsoft_mdm.go`) | Reference for what real Windows clients accept in MS-MDE2 / OMA-DM (no code copied) | MIT |
| Microsoft Open Specifications [MS-MDE2], [MS-MDM], [MS-XCEP], [MS-WSTEP] | Windows enrollment and management protocols | Microsoft Open Specifications Promise |
| Microsoft Policy CSP DDF v2 files | Windows policy list. **Not included**: each admin downloads the zip from Microsoft and uploads it; the list is built on their own server | Microsoft |
| [DB-IP IP to City Lite](https://db-ip.com) (via npm `@ip-location-db/dbip-city-mmdb`) | Approximate location from public IP. Downloaded by `install.sh`, not included | CC BY 4.0 - attribution "IP Geolocation by DB-IP" is shown in the UI |
| [OpenStreetMap](https://www.openstreetmap.org/copyright) tiles | Small maps on device pages (cached by the app) | ODbL - "© OpenStreetMap" shown; follow the [tile usage policy](https://operations.osmfoundation.org/policies/tiles/) or point to your own tile server |
| Apple Root CA (`app/mdmapp/apple-root-ca.pem`) | Verifies Apple's software update feed (gdmf.apple.com) | Public certificate |
| Python packages in `app/requirements.txt` (FastAPI, Starlette, Uvicorn, Jinja2, cryptography, argon2-cffi, PyOTP, py_webauthn, maxminddb, qrcode, defusedxml, ...) | Web app | Their respective open-source licences (MIT, BSD, Apache-2.0, PSF) |

"Apple", "macOS", "iOS", "Windows" and other names are trademarks of their owners. OMDM is not affiliated with them.
