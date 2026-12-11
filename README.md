# absec-mcp (moved)

`@agentbreach/absec-mcp` is now developed in the absec monorepo:
**https://github.com/AgentBreach/absec/tree/main/packages/mcp**

The npm package name, the `absec-mcp` binary and the six tools (`review_diff`, `review_file`, `review_paths`, `explain_finding`, `apply_fix_preview`, `list_rules`) are unchanged. From 0.2.0 the review tools also run gitleaks, osv-scanner and opengrep/semgrep when installed, report per-engine coverage, and mark proof candidates.

```bash
claude mcp add absec -- npx -y @agentbreach/absec-mcp@0.2.0
```

This repository is kept for history (0.1.0). Please open issues and pull requests on AgentBreach/absec.

## License

Apache-2.0 © Agent Breach
