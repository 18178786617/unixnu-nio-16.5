# Vendored pinned NIO firmware input

The CI workflow used to check out `18178786617/UniXNU-nio` at
`76508c6db3d374c0c8ca4c50ee2e949464204a04` for two firmware inputs. On
2026-12-18 GitHub Actions run `50271351185` (R126) failed before any build step:
the runner received `repository 'https://github.com/18178786617/UniXNU-nio/' not
found` while checking out that dependency. The local pinned checkout at that
same commit still contains the exact blobs, so the two files are carried with
the device source for reproducible CI builds:

| File here | Pinned source path | Git blob | SHA-256 |
|---|---|---|---|
| `package/GpuFirmwareA650.c` | `package/GpuFirmwareA650.c` | `ffce41c6107dd690d3a3dccf703dcd12b40fa61a` | `b496200b2412ed50ab3c02cb6df19e2d45e610e53f041a37aa540e625ae150e8` (LF-normalized; 262711 bytes) |
| `rootfs/tsfw.bin.b64` | `rootfs/tsfw.bin` | `9ac867b49b53ca1759c2a90ccea6ef8be4b402cb` | `7ac8fe91759759ca46ea4a7232ed74ad858194aaa741986a060c4de3d1b272c4` (decoded; 88308 bytes) |

The generated `rootfs/tsfw.bin` stays ignored by `.gitignore` and is decoded by
the workflow into that path (the same path the pinned input originally used)
after a strict length/SHA-256 check. `GpuFirmwareA650.c` is the original text
C array; the GPU builder verifies its LF-normalized SHA-256. No bytes of either
input are synthesized or changed here.
