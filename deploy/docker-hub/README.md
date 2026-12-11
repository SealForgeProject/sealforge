# SealForge on Docker Hub

Copy the short description and the matching README into each Docker Hub
repository when the release images are published.

| Repository | Short description |
|------------|-------------------|
| [`sealforge/web`](web.md) | SealForge web application and REST API for PKCS#11 code signing |
| [`sealforge/worker-jsign`](worker-jsign.md) | SealForge signing worker: Jsign, OpenSC and PKCS#11 token access |

The two SealForge images are published together for one release tag and are not
interchangeable. Deployment always pins the release tag and the SHA-256 index
digest recorded in the protected release register.

The reverse proxy is not a SealForge-published image. The base Compose file
pins the unmodified Docker Official Nginx image by tag and index digest.

## Shared links

- Website: <https://getsealforge.com>
- Project home: <https://github.com/SealForgeProject>
- Application source: <https://github.com/SealForgeProject/sealforge>
- Website source: <https://github.com/SealForgeProject/site>
- Docker Hub: <https://hub.docker.com/u/sealforge>

## Release-specific values

Each published README names the release tag and the two image index digests
from the protected release register. Keep the descriptions free of placeholder
release values; the register is the only source for a tag and its digests.
