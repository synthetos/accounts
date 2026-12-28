import { appendFileSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { spawnSync } from 'node:child_process';
import { contextHash } from './context.mjs';
import { summarize, issueBody } from './summary.mjs';

/** Clears the last run's outputs and decides whether earlier results may be reused. */
function prepare(mode, cwd) {
  const paths = {
    report: join(cwd, 'reports/release-mutation.json'),
    incremental: join(cwd, 'reports/stryker-incremental.json'),
    context: join(cwd, 'reports/mutation-context.txt'),
    issue: join(cwd, 'reports/mutation-issue.md'),
  };
  const fingerprint = contextHash(cwd);
  const reusable = existsSync(paths.incremental) && existsSync(paths.context) && readFileSync(paths.context, 'utf8') === fingerprint;
  const force = mode === 'full' || !reusable;
  mkdirSync(join(cwd, 'reports'), { recursive: true });
  for (const file of [paths.report, paths.context, paths.issue]) rmSync(file, { force: true });
  if (force) rmSync(paths.incremental, { force: true });
  return { paths, fingerprint, force };
}

/** The fresh report's summary. A tool process that did not finish has no report worth reading. */
function readSummary(result, reportPath) {
  if (result.error) throw result.error;
  if (result.signal) throw new Error(`Mutation tool stopped early (${result.signal}); its report is incomplete`);
  if (!existsSync(reportPath)) throw new Error('Mutation run did not produce a fresh report');
  return summarize(JSON.parse(readFileSync(reportPath, 'utf8')));
}

/** Writes the issue text, the reuse fingerprint of a complete run, and the workflow outputs. */
function record({ paths, fingerprint }, result, summary, env) {
  const runUrl = env.GITHUB_REPOSITORY && env.GITHUB_RUN_ID ? `https://github.com/${env.GITHUB_REPOSITORY}/actions/runs/${env.GITHUB_RUN_ID}` : 'reports/release-mutation.json';
  writeFileSync(paths.issue, issueBody(summary, runUrl));
  const complete = result.status === 0 || (result.status === 1 && summary.below);
  const cacheable = complete && existsSync(paths.incremental);
  if (cacheable) writeFileSync(paths.context, fingerprint);
  if (env.GITHUB_OUTPUT) appendFileSync(env.GITHUB_OUTPUT, `below=${summary.below}\ncacheable=${cacheable}\n`);
}

export function runMutation(mode, { cwd = process.cwd(), execute = spawnSync, env = process.env } = {}) {
  if (!['full', 'quick'].includes(mode)) throw new Error('usage: node tools/mutation/run.mjs full|quick');
  const run = prepare(mode, cwd);
  console.log(run.force ? 'Mutation: full run (requested, cold cache, or changed test/config inputs).' : 'Mutation: reuse unchanged results; changed mutants are retested.');
  const args = [join(cwd, 'node_modules/@stryker-mutator/core/bin/stryker.js'), 'run', '--incremental', ...(run.force ? ['--force'] : [])];
  const result = execute(process.execPath, args, { cwd, stdio: 'inherit' });
  const summary = readSummary(result, run.paths.report);
  record(run, result, summary, env);
  console.log(JSON.stringify(summary.groups, null, 2));
  return summary.below ? 1 : (result.status ?? 1);
}
if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try { process.exitCode = runMutation(process.argv[2]); }
  catch (error) { console.error(error.message); process.exitCode = 1; }
}
