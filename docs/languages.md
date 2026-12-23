# Languages

The depth of analysis differs by language. The table with the evidence for each row is kept with the validation reports:
[`reports/validation/architecture/language-matrix.md`](../reports/validation/architecture/language-matrix.md).

In short: Python, Java, JavaScript/TypeScript and Go have data-flow analysis across functions and files; C/C++ has its own
abstract interpreter with memory-lifetime and integer checks; Rust and PHP have pattern rules only. Configuration, CI,
Kubernetes, Terraform, Docker and dependency manifests have rule checks. Real-repository behaviour per language is in
[`reports/validation/real_world/`](../reports/validation/real_world/).
