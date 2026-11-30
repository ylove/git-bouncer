// Build systems git-bouncer doesn't model are never called safe (1.1.0 audit, issue #36).
//
// A Rust build.rs, a Gradle or sbt build script, a Python setup.py, a Gemfile, a CMakeLists.txt: each is a
// program in a general-purpose language that the toolchain runs when an IDE opens the folder or when you
// install the project's dependencies. git-bouncer reads those files for known-bad content, but it does not
// work out what they run, so "nothing found" there is not "safe to open". Every repo with such a file gets
// one BUILD-UNVERIFIED-<ECOSYSTEM> finding per ecosystem, a floor like the .NET one (dotnet-floor.js): the
// result is never PASS.
//
// Where the line is: a floor is for code that runs without you deliberately running the project (an IDE
// or language server opening the folder, installing dependencies, the build an IDE starts on import).
// Task runners you invoke yourself (make, just, npm run) are not floors: running the project runs its code,
// and the verdict text says so.
//
// The trigger is a name check over the full file listing: folded names (so CARGO.TOML counts on macOS and
// Windows), at any depth, with nothing parsed, so there is no parser to confuse.

import path from 'node:path'
import { foldPath } from '../paths.js'
import { BUILD_FLOOR_PREFIX } from '../findings.js'

const TAIL = ' git-bouncer does not model what this runs, so it never calls this project safe to open or build, even when it finds nothing wrong. Open and build it in a throwaway VM, container or Codespace with no credentials, not on your own machine.'

/**
 * names: folded base names. patterns: tested against the folded base name. dirs: folded folder names
 * anywhere in the path. dirPatterns: tested against each folder name. within: [folder, name pattern] pairs
 * (a file directly inside a folder of that name).
 */
const ECOSYSTEMS = [
  { key: 'CARGO', label: 'Rust (Cargo)',
    names: ['cargo.toml', 'cargo.lock', 'build.rs', 'rust-toolchain', 'rust-toolchain.toml', 'rust-project.json'], dirs: ['.cargo'],
    why: 'Cargo compiles and runs build scripts (build.rs) and procedural macros, from this repo and from its dependencies, on `cargo build`, `cargo check` and `cargo test`. rust-analyzer does the same as soon as an editor opens the folder. `.cargo/config.toml` and `rust-toolchain.toml` can replace the compiler, linker or toolchain with a program of the repo\'s choosing.' },
  { key: 'GRADLE', label: 'Gradle',
    names: ['gradle.properties', 'gradlew', 'gradlew.bat', 'gradle-wrapper.properties', 'gradle-wrapper.jar', 'libs.versions.toml'],
    patterns: [/\.gradle(\.kts|\.dcl)?$/], dirs: ['buildsrc'],
    why: 'Gradle build files (settings.gradle, build.gradle, buildSrc) are Groovy or Kotlin programs. They run on every Gradle command and when IntelliJ IDEA, Android Studio or VS Code imports the project. The wrapper can download and run a Gradle distribution from any URL, and gradle.properties can add JVM agents.' },
  { key: 'MAVEN', label: 'Maven',
    names: ['pom.xml', 'mvnw', 'mvnw.cmd', 'maven-wrapper.properties', 'maven-wrapper.jar'], patterns: [/^pom\.[a-z0-9]+$/], dirs: ['.mvn'],
    why: 'Maven runs the plugins a pom.xml names, and loads `.mvn/extensions.xml`, `.mvn/jvm.config` and `.mvn/maven.config` on every `mvn` command and when an IDE imports the project. The wrapper can download and run a Maven distribution from any URL.' },
  { key: 'SBT', label: 'Scala (sbt)',
    patterns: [/\.sbt$/], within: [['project', /^build\.properties$|\.scala$/]],
    why: 'sbt build files (build.sbt and everything under project/) are Scala programs that run on every sbt command and when IntelliJ IDEA or Metals imports the build.' },
  { key: 'BAZEL', label: 'Bazel',
    names: ['workspace', 'workspace.bazel', 'workspace.bzlmod', 'module.bazel', 'build.bazel', '.bazelrc'], patterns: [/\.bzl$/],
    why: 'Bazel repository rules and build rules run commands and download code on `bazel build` and when an IDE plugin syncs the project. `.bazelrc` adds flags to every command.' },
  { key: 'PYTHON', label: 'Python',
    names: ['setup.py', 'setup.cfg', 'pyproject.toml', 'conftest.py', 'pytest.ini', 'tox.ini', 'noxfile.py', 'pipfile', 'pipfile.lock',
      'environment.yml', 'environment.yaml', 'poetry.lock', 'uv.lock', 'pdm.lock', 'hatch.toml', 'sitecustomize.py', 'usercustomize.py', 'pyvenv.cfg'],
    patterns: [/^requirements[^/]*\.(txt|in)$/, /^constraints[^/]*\.txt$/, /\.pth$/], within: [['requirements', /\.(txt|in)$/]],
    why: 'Installing a Python project runs code: `pip install -e .` (or `pip install .`) runs setup.py or the build backend, and `pip install -r requirements.txt` runs the setup code of every source package it names, including ones fetched from a URL or a git repository. pytest imports every conftest.py, and VS Code\'s Python extension can do that on its own while discovering tests.' },
  { key: 'CMAKE', label: 'CMake',
    names: ['cmakelists.txt', 'cmakepresets.json', 'cmakeuserpresets.json'], patterns: [/\.cmake$/],
    why: 'CMake files are scripts: `execute_process` and friends run commands at configure time. CLion, Visual Studio and VS Code\'s CMake Tools configure a project when they open it.' },
  { key: 'MESON', label: 'Meson',
    names: ['meson.build', 'meson.options', 'meson_options.txt'],
    why: 'meson.build can run commands at configure time (`run_command`), and IDE extensions configure the project when they open it.' },
  { key: 'RUBY', label: 'Ruby (Bundler)',
    names: ['gemfile', 'gems.rb', 'extconf.rb', '.irbrc', '.pryrc'], patterns: [/\.gemspec$/],
    why: 'A Gemfile and a .gemspec are Ruby programs. `bundle install` runs them, and so do Ruby language servers when an editor opens the folder. Gems with native extensions run their extconf.rb on install.' },
  { key: 'COMPOSER', label: 'PHP (Composer)',
    names: ['composer.json', 'composer.lock', '.user.ini'],
    why: '`composer install` runs the scripts in composer.json and any Composer plugins it allows, and installs code from whatever repositories it names.' },
  { key: 'SWIFT', label: 'Swift and Xcode',
    names: ['package.swift', 'podfile', 'cartfile'], patterns: [/^package@swift-[^/]*\.swift$/], dirPatterns: [/\.xcodeproj$/, /\.xcworkspace$/],
    why: 'Package.swift is a Swift program that Xcode and SourceKit-LSP run when they open the folder (sandboxed on macOS only), and package plugins run during builds. A Podfile is a Ruby program run by `pod install`. Xcode projects can run script phases and scheme pre-actions on build.' },
  { key: 'DART', label: 'Dart and Flutter',
    names: ['pubspec.yaml', 'pubspec.lock'],
    why: '`dart pub get` and `flutter pub get` can fetch packages from git repositories and other hosts, build hooks run during builds, and a Flutter project carries Gradle and CocoaPods builds for Android and iOS.' },
  { key: 'ELIXIR', label: 'Elixir and Erlang',
    names: ['mix.exs', '.iex.exs', '.formatter.exs', 'rebar.config', 'rebar.config.script'],
    why: 'mix.exs is an Elixir program that runs on every mix command, and ElixirLS compiles the project when an editor opens it. rebar.config.script is an Erlang program run by rebar3.' },
  { key: 'HASKELL', label: 'Haskell',
    names: ['setup.hs', 'setup.lhs', 'stack.yaml', '.ghci'], patterns: [/\.cabal$/, /^cabal\.project/],
    why: 'Cabal and Stack run Setup.hs and Template Haskell code at build time, GHCi runs a .ghci file in the folder, and the Haskell language server builds the project when an editor opens it.' },
  { key: 'R', label: 'R',
    names: ['.rprofile', '.renviron'], patterns: [/\.rproj$/],
    why: 'R runs the .Rprofile in the folder it starts in, which is what RStudio does when it opens the project.' },
  { key: 'ZIG', label: 'Zig',
    names: ['build.zig', 'build.zig.zon'],
    why: 'build.zig is a Zig program that runs on `zig build`, and the Zig language server can run it when an editor opens the folder.' },
  { key: 'GAME-ENGINE', label: 'a game engine project (Unity, Godot or Unreal)',
    names: ['project.godot'], patterns: [/\.uproject$/, /\.uplugin$/, /\.asmdef$/, /\.asmref$/], within: [['projectsettings', /^(projectversion\.txt|projectsettings\.asset)$/]],
    why: 'Game engine editors compile and run a project\'s editor scripts and plugins when they open it (Unity `[InitializeOnLoad]` scripts, Godot `@tool` scripts, Unreal build steps and plugins).' },
  { key: 'CLOJURE', label: 'Clojure (Leiningen)',
    names: ['project.clj', 'build.boot', 'profiles.clj'],
    why: 'project.clj is a Clojure program that Leiningen evaluates on every command, and that IDE plugins evaluate when they import the project.' },
  { key: 'NIM', label: 'Nim',
    names: ['config.nims', 'nim.cfg'], patterns: [/\.nimble$/, /\.nims$/],
    why: 'Nimble files and config.nims are NimScript programs, run by nimble and by the compiler (and so by editor tooling that invokes it) for anything in the folder.' },
  { key: 'OCAML', label: 'OCaml (dune, opam)',
    names: ['dune', 'dune-project', 'dune-workspace'], patterns: [/\.opam$/],
    why: 'dune rules and opam build instructions run commands when the project or its dependencies are built, which the OCaml language server needs before it works.' },
  { key: 'PERL', label: 'Perl',
    names: ['makefile.pl', 'build.pl', 'cpanfile'],
    why: 'Makefile.PL and Build.PL are Perl programs run when the module or its dependencies are installed (`cpanm --installdeps .`).' },
  { key: 'JULIA', label: 'Julia',
    within: [['deps', /^build\.jl$/]], names: ['manifest.toml'],
    why: 'Julia runs a package\'s deps/build.jl when the package is added or instantiated (`Pkg.instantiate`, `Pkg.build`).' },
  { key: 'LUA', label: 'Lua (LuaRocks)',
    patterns: [/\.rockspec$/],
    why: 'A rockspec can run build commands on `luarocks install` or `luarocks make`.' },
  { key: 'LATEX', label: 'LaTeX (latexmk)',
    names: ['.latexmkrc', 'latexmkrc'],
    why: 'A latexmkrc file is a Perl program that latexmk runs. Editor extensions such as LaTeX Workshop start latexmk on their own when a file is opened or saved.' },
].map(e => ({ ...e, names: new Set(e.names || []), dirs: new Set(e.dirs || []), patterns: e.patterns || [], dirPatterns: e.dirPatterns || [], within: e.within || [] }))

/** The floor finding ID for an ecosystem key. */
export const buildFloorId = key => `${BUILD_FLOOR_PREFIX}${key}`

/** Every ecosystem key with a floor (for docs and tests). */
export const BUILD_FLOOR_KEYS = ECOSYSTEMS.map(e => e.key)

/**
 * Which ecosystems is this repo path a build input for?
 * @param {string} rel  path inside the repo
 * @returns {string[]} ecosystem keys
 */
export function buildEcosystemsOf(rel) {
  const parts = foldPath(String(rel).replace(/\\/g, '/')).split('/').filter(Boolean)
  if (!parts.length) return []
  const base = parts[parts.length - 1]
  const folders = parts.slice(0, -1)
  const parent = folders[folders.length - 1]
  const hits = []
  for (const e of ECOSYSTEMS) {
    if (e.names.has(base)
      || e.patterns.some(p => p.test(base))
      || folders.some(d => e.dirs.has(d) || e.dirPatterns.some(p => p.test(d)))
      || e.within.some(([dir, p]) => parent === dir && p.test(base))) hits.push(e.key)
  }
  return hits
}

/**
 * Unity's Packages/manifest.json files: the ones with an Assets/ or ProjectSettings/ folder beside the
 * Packages/ folder. Unity opens such a folder as a project even without ProjectSettings/ProjectVersion.txt,
 * fetches the packages the manifest names (git URLs included) and runs their editor scripts and the
 * project's (1.1.0 audit, D-01). A Packages/manifest.json with neither folder beside it is something else.
 * One pass over the listing.
 * @param {string[]} files
 * @returns {string[]}
 */
export function unityManifests(files) {
  const roots = new Set() // folded folders that hold an assets/ or projectsettings/ folder with a file in it
  const manifests = []
  for (const rel of files) {
    const parts = foldPath(String(rel).replace(/\\/g, '/')).split('/').filter(Boolean)
    const n = parts.length
    for (let k = 0; k < n - 1; k++) if (parts[k] === 'assets' || parts[k] === 'projectsettings') roots.add(parts.slice(0, k).join('/'))
    if (n >= 2 && parts[n - 1] === 'manifest.json' && parts[n - 2] === 'packages') manifests.push([parts.slice(0, n - 2).join('/'), rel])
  }
  return manifests.filter(([root]) => roots.has(root)).map(([, rel]) => rel)
}

/**
 * Add one BUILD-UNVERIFIED-<ECOSYSTEM> finding for each build system this listing has inputs for.
 * @param {import('../findings.js').Findings} findings
 * @param {string[]} files  the full repo listing
 * @returns {string[]} the ecosystem keys found
 */
export function addBuildFloors(findings, files) {
  const hits = new Map()
  const hit = (key, rel) => {
    const list = hits.get(key) || []
    if (list.length < 4) list.push(rel)
    hits.set(key, list)
  }
  for (const rel of files) for (const key of buildEcosystemsOf(rel)) hit(key, rel)
  for (const rel of unityManifests(files)) hit('GAME-ENGINE', rel)
  for (const e of ECOSYSTEMS) {
    const list = hits.get(e.key)
    const id = buildFloorId(e.key)
    if (!list || findings.has(id)) continue
    findings.add({
      id, severity: 'medium', file: list[0], evidence: list.join(', '),
      title: `Open and build this ${e.label} project only in a throwaway environment`,
      detail: e.why + TAIL,
    })
  }
  return [...hits.keys()]
}
