const fs = require('fs');
const path = require('path');
const artifact = require('@actions/artifact');

const root = path.join(process.env.GITHUB_WORKSPACE || process.cwd(), 'work', 'output');
const files = [];

function walk(dir) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walk(full);
    else if (entry.isFile()) files.push(full);
  }
}

async function main() {
  if (!fs.existsSync(root)) throw new Error('Analysis output directory does not exist: ' + root);
  walk(root);
  if (!files.length) throw new Error('Analysis output is empty');

  // JavaScript actions receive ACTIONS_RUNTIME_URL and ACTIONS_RUNTIME_TOKEN
  // from the runner. GITHUB_TOKEN is not an artifact-runtime JWT.
  if (!process.env.ACTIONS_RUNTIME_URL || !process.env.ACTIONS_RUNTIME_TOKEN) {
    throw new Error('Runner did not provide artifact runtime credentials to the local action');
  }

  const client = new artifact.DefaultArtifactClient();
  const name = 'snaptube-semantic-analysis-' + process.env.GITHUB_RUN_NUMBER;
  const result = await client.uploadArtifact(name, files, root, {
    retentionDays: 30,
    compressionLevel: 6
  });
  console.log('Artifact upload completed: ' + JSON.stringify(result));
}

main().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
