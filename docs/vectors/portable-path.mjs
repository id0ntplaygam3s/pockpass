// One place that decides how a path is *printed*, because the answer is not "relative to the current
// directory" (D38).
//
// The generators write into the repository, but a harness may hand them a scratch path outside it - a
// fuzz corpus emitted into `${HOME}/.cache/...`, for example. `path.relative(cwd, that)` then produces
// `../../../../../../../../home/<user>/.cache/...`, and a log line that names one account is both a
// leak and different on every machine. `check-no-machine-paths.py` caught exactly that line in a
// receipt, which is why this file exists.
//
// The rule is the same one the shell harnesses use: relative when inside the working directory,
// `${HOME}/...` when under the home directory, absolute otherwise. The value is display text; the work
// itself always uses the resolved path.
import path from 'node:path';

export function displayPath(target) {
  const abs = path.resolve(target);
  const cwd = process.cwd();
  if (abs === cwd) return '.';
  if (abs.startsWith(cwd + path.sep)) return path.relative(cwd, abs);
  const home = process.env.HOME;
  if (home && (abs === home || abs.startsWith(home + path.sep))) {
    return '${HOME}' + abs.slice(home.length);
  }
  return abs;
}
