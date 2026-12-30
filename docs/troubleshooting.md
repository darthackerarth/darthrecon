# Troubleshooting

- **Exit 3.** Inspect source states and the normalized scope in the JSON report.
  Legacy host lists always count as partial. Patchy collection can produce
  unverified absences even when the analysis succeeded.
- **Excluded hosts.** Compare the observed host's canonical name with the
  allowlist. Add a subtree only if its descendants are within the authorized scope.
- **Source or record validation error.** The error identifies a one-based
  source or record position when applicable. Compare the field names and
  types with [the evidence reference](architecture.md). Convert inputs to UTF-8.
- **No findings.** Review whether the snapshot includes suitable evidence.
  Inventory-only rows record presence. Imported HTTP redirects and error
  responses receive conservative browser header treatment.
- **Output failure.** Create the destination directory first. Use an output
  path distinct from all inputs and check its permissions.
- **Wheel or Python problem.** Verify `python --version` and run
  `python -m pip install .` in the environment where you plan to run the CLI.
