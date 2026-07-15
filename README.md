# Sentinel IaC Guardrail Engine

Sentinel is an enterprise-grade Infrastructure-as-Code (IaC) configuration and dependency graph security scanner.

## Features
- **Baseline Inheritance**: Reconcile nested baseline configurations with C3 Method Resolution Order (MRO) and tie-breakers.
- **Resource Graph Modeling**: Parses IaC config files to build a directed graph model containing nodes (resources) and edges (dependencies / connections).
- **Graph Auditor queries**: Run audits on resource graphs to find insecure patterns like public subnets routing to unencrypted databases.
- **25 Auditing Plugins**: Pre-built security audits for AWS, GCP, Kubernetes, Snowflake, and more.
- **Visualization Layouts**: Render graphs to ASCII tree, DOT syntax, and Cytoscape.js layouts.

## Installation
```bash
pip install -r requirements.txt
pip install -e .
```

## CLI Usage
```bash
# Reconcile a baseline configuration group
sentinel reconcile -d baselines/ -p prod_env

# Scan an IaC plan file and output security audit results
sentinel scan -d baselines/ -p prod_env -f iac_config.json
```
