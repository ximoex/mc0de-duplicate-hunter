# mc0de-duplicate-hunter 1.0.0

Find groups of byte-identical files without changing originals.

Requires Node.js 18 or later. MIT. Run npm test in the extracted source directory.

    mc0de-duplicate-hunter ROOT [--max-file BYTES] [--max-total BYTES] [--stream-timeout SECONDS] [--json] [--quiet] [--output PATH]
    mc0de-duplicate-hunter --help
    mc0de-duplicate-hunter --version

Example from the extracted folder

    node mc0de-duplicate-hunter.cjs ./photos --json --output ./duplicates.json

Use spaces between arguments. Quote paths with spaces. Prefix relative paths beginning with a dash with ./.
--quiet keeps final results. --json emits one object. --output requires a fresh path with an existing parent and creates JSON exclusively. Never use an existing file. A failed write can leave a partial file.

Exit 0 means complete without findings. Exit 2 indicates findings or incomplete coverage. Exit 1 indicates invalid arguments, fatal input or output failure. Check complete before interpreting an empty result. Numeric IDs preserve privacy at the cost of direct identification and can change between runs. Reports disclose counts and classifications. Keep reports and shell history private.


## Interpreting groups

DH-001 identifies a group verified by size, SHA-256 and direct byte comparison. Group IDs refer to results with sorted numeric file IDs. IDs follow sorted relative paths. Hard links to the same inode count once. Empty files qualify. Redundant bytes count all copies beyond one per group, with no guarantee of physical disk savings. Incomplete scans can omit groups. No deletion, linking, cross-root comparison or baseline checks. Similarity detection is deferred.

Local scans use bounded directory iteration where traversal is needed. Limits are 10,000 entries, depth 20 and 60 seconds. Links, unreadable relevant entries or detected changes can make a scan incomplete. Recursive scans skip .git and node_modules unless explicitly required. Git ignore files do not control scanning. Use stable local inputs. Identity and containment checks cannot prevent every hostile concurrent filesystem change.


Optional bounds use integer values. --max-file defaults to 4294967296 bytes, --max-total to 10737418240 bytes. Each accepts 1048576 through 1099511627776 bytes. --stream-timeout accepts 60 through 86400 seconds and defaults to 3600. A single monotonic deadline covers content reads after traversal. A pending OS read may take time to return. Reads use at most 1 MiB per chunk. Verification rereads also consume the total budget. Files above the individual limit are skipped. Running out of time or having insufficient budget for a read makes coverage incomplete.


## Links

- Website: [mc0de.com](https://mc0de.com/)
- Source code: [github.com/ximoex/mc0de-duplicate-hunter](https://github.com/ximoex/mc0de-duplicate-hunter)
- npm: [npmjs.com/package/mc0de-duplicate-hunter](https://www.npmjs.com/package/mc0de-duplicate-hunter)

© 2026 mC0de. Released under the MIT License.
