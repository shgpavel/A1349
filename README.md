### A1349 
schedulers related research papers and implementations

#### Model
- [scx_A1349 v3: the aged-bid auction](docs/model-v3.md) — the scheduler as it is now: fixed keys, burst prediction, hogs, results on the i7-1260P. The proofs are in [theory/lean](theory/lean/README.md#v3-spec)

#### Case studies
- [Case study: i7-1260P](docs/case-study-i7-1260p.md) — scx_A1349 vs the default scheduler on a 4P+8E hybrid laptop: SMT hiding the P/E split, the knob sweep, results on 7.3-rc5
- [Case study: Core Ultra 7 265K](docs/case-study-core-ultra-7-265k.md) — 8P+12E desktop: interactive tasks behind CPU hogs, the global STARVED FIFO under sysbench, revocation, free-disposal dispatch and the bounded sync handoff

#### Platforms
- [Apple M4 and M6](docs/apple-m4-m6.md) — N-tier model, device-tree tier detection, arm64 build, newsahi kernel config, emulated 4P+6E and three-tier runs

#### Running scx_A1349 at boot
```
make -C impl/scx_A1349
sudo make -C impl/scx_A1349 install-service
sudo systemctl enable --now scx_A1349
```
This installs `/usr/local/bin/scx_A1349`, `/etc/systemd/system/scx_A1349.service` and, if missing, `/etc/default/scx_A1349`, where `SCX_A1349_FLAGS` takes extra flags. If the kernel ejects the scheduler, systemd restarts it after 1 s and gives up after 5 starts in 5 minutes, which leaves the kernel default (EEVDF) running. Stop the service before running the benchmarks (`sudo systemctl stop scx_A1349`): the harness refuses to measure while another sched_ext scheduler is attached. `sudo make -C impl/scx_A1349 uninstall-service` removes the unit and the binary.
