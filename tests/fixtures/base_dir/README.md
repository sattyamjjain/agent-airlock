# Base-directory path readings

`whatwg_file_urls_node22.json` records, for each spelling, the file a WHATWG client opens:
Node 22's `new URL(spelling)` followed by `url.fileURLToPath` on POSIX (`node_path`), or
why it opens none (`node_error`). `tests/test_base_directory_1_3_10.py` holds
`agent_airlock._base_dir.file_uri_paths` to it: each path Node opens is one of the paths
the reader returns, or the reader refuses the spelling. The test never runs Node.

To re-record (Node on PATH), feed the spellings as a JSON list on stdin to:

```js
const { fileURLToPath } = require('url');
let data = '';
process.stdin.on('data', c => data += c).on('end', () => {
  console.log(JSON.stringify(JSON.parse(data).map(s => {
    try {
      const u = new URL(s);
      if (u.protocol !== 'file:') return [s, null, 'scheme:' + u.protocol];
      try { return [s, fileURLToPath(u), null]; }
      catch (e) { return [s, null, 'fileURLToPath:' + e.code]; }
    } catch (e) { return [s, null, 'URL:' + e.code]; }
  })));
});
```
