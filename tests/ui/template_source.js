// Resolve owned page scripts for VM-based UI tests without running a web server.
// Static vendor libraries are intentionally not inlined into the test context.
const fs = require('fs');
const path = require('path');

function loadTemplate(filename) {
  const templatePath = path.resolve(filename);
  const staticRoot = path.resolve(path.dirname(templatePath), '../static/pages');
  return fs
    .readFileSync(templatePath, 'utf8')
    .replace(
      /<script\s+src=["']\/static\/pages\/([^"']+)["']\s*><\/script>/g,
      (_tag, relativeName) => {
        const scriptPath = path.resolve(staticRoot, relativeName);
        const relative = path.relative(staticRoot, scriptPath);
        if (relative.startsWith('..') || path.isAbsolute(relative)) {
          throw new Error('Page script escaped the owned static directory');
        }
        return '<script>\n' + fs.readFileSync(scriptPath, 'utf8') + '\n</script>';
      },
    )
    .replace(/\r\n/g, '\n');
}

module.exports = { loadTemplate };
