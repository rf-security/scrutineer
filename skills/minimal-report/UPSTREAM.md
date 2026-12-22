# Upstream provenance

`references/minimize-vuln-report.md` is a copy of the `minimize-vuln-report`
skill. This file is for maintainers; the prompt never points the model at it.

| | |
|---|---|
| Repository | https://github.com/scovetta/minimize-vuln-report |
| Path | `skills/minimize-vuln-report/SKILL.md` |
| Pinned commit | `37cdb1fdf86d503f3ef45e64d6dfd6fbf7658651` |
| License | MIT, Copyright (c) 2026 Michael Scovetta (`LICENSE.upstream`) |

- `references/minimize-vuln-report.md` is upstream's text with its YAML
  frontmatter replaced by a provenance comment. Changes belong upstream.
- `SKILL.md` and `schema.json` are Scrutineer's own. The wrapper replaces
  upstream's input, container and output handling, which assume an interactive
  session with Docker.
- Upstream's `references/sources.md` is not copied: the finding comes from the
  API, not from one of the formats it describes.

## Updating

Replace everything after the provenance comment with the new body, update the
commit here and in the comment, then check that the section names `SKILL.md`
cites still exist: `go test ./internal/skills -run MinimalReport`.
