# The tooling of tcpdumpRustBee

- `reference/`: what the hive's judge reads of this project: `project.json` (the units, their bounds, the image the
  judge uses), `build-reference` (upstream's C with AddressSanitizer, and the generator of cases with the corpus and
  the reach table inside it), `build-unit` (one unit's hybrid build; it also holds the project's rule on what a
  unit's file may hold: `port/UNITS.md`), `sources.sh` (the C files of tcpdump's printing path). The judge is the
  hive's (`docs/reference-judge.md` of Bee-ruche/hive): it runs these scripts in containers without network.
- `check.sh`: the quick check of one unit, for who writes it: the same scripts, on cases drawn now, then upstream's
  tests through the unit's build.
- `upstream-tests.sh`: upstream's offline tests (the corpus) through a driver, compared with upstream's expected
  files. Through the reference: 606 of 606.
- `corpus/`: how the corpus (`harness/corpus/tests.bin`, `TESTS.md`) is written from `upstream/tests/`, with the
  system's libpcap, in an image of its own (`corpus/Dockerfile`; the judge's images hold no libpcap).
- `units/make-glue.sh`: writes each unit's glue, blank and reach wrapper from `harness/units.txt`.
- `sandbox/`: where project code runs on your machine, and nowhere else.
- `../.github/workflows/judge-check.yml`: on each pull request, the corpus and the glue written again and compared,
  upstream's tests through the reference, and the hive's judge asking the tip itself, unit by unit, whether the
  machine works.

Every script here runs project code: run it in the sandbox (or, for the corpus, in its own image), never on your
machine itself.

## Sandbox

Two forms, the same as for every project of the hive:

- **The image** (`sandbox/Dockerfile`): the system and the compilers the judge uses for this project. `AGENTS.md`
  gives the two commands: build the image (with network; it holds nothing of the project), then run the check in
  it with `sandbox/docker.sh`: without network, the clone mounted read-only, a 2 GB `/tmp`.
- **Without Docker** (`sandbox/sans-docker.sh <command>`, Linux): no network, none of your environment, an empty
  home; the work tree is the one writable place, but for its guarded paths, read-only there: `.git` (its history
  only), `.github`, `.claude`, `.mcp.json`, `AGENTS.md`, `CLAUDE.md`, what the project's settings protect (`bee/`,
  `upstream/`, `libpcap/`, `harness/`, `port/UNITS.md`, `README.md`, `LICENSE`, `.gitignore`), the settings
  (`hive/`) and `.gitattributes`. A unit, `port/<unit>.rs`, is the command's to write. The check writes in the
  sandbox's own `/tmp` only. After a run, treat what stays writable as untrusted: the rest of the tree, and any new
  path (an instructions file for an agent among them). It shows the machine's own `/usr`: it serves this project
  only where `cc`, `rustc` and `ld.lld` live there. A compiler installed in your home folder is not shown inside
  (the home is hidden, on purpose): use the image then. Both launchers are cjsonRustBee's, with this project's
  guarded paths and names; their tests live there (`bee/sandbox/test_sandbox.sh`, `test_docker.sh` of
  Bee-ruche/cjsonRustBee).
