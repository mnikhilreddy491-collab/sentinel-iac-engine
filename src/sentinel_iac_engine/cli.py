import os
import json
import click
from typing import Dict, Any, List

from sentinel_iac_engine.core.reconciler import PolicyReconciler
from sentinel_iac_engine.core.visualizer import GraphVisualizer
from sentinel_iac_engine.core.resource_graph import ResourceGraph
from sentinel_iac_engine.core.graph_auditor import GraphAuditor
from sentinel_iac_engine.core.exceptions import PolicyError, ResolutionError
from sentinel_iac_engine.plugins import PLUGINS_MAP

def decrypt_value(val: Any) -> Any:
    if isinstance(val, str):
        return val.replace("vault:sealed:", "")
    return val

def decrypt_dict_in_place(d: dict) -> dict:
    for k, v in d.items():
        if isinstance(v, dict):
            decrypt_dict_in_place(v)
        elif isinstance(v, list):
            d[k] = [decrypt_value(x) for x in v]
        else:
            d[k] = decrypt_value(v)
    return d

@click.group()
@click.option('-d', '--directory', '--policies-dir', 'policies_dir', 
              type=click.Path(exists=True, file_okay=False, dir_okay=True), 
              required=False, help="Directory containing baseline policy files.")
@click.pass_context
def main(ctx: click.Context, policies_dir: str) -> None:
    ctx.ensure_object(dict)
    ctx.obj['policies_dir'] = policies_dir

@main.command()
@click.argument('service_policy_id')
@click.option('-e', '--env', 'envs', multiple=True, type=str, help="Environment variables in KEY=VAL format.")
@click.option('--decrypt', is_flag=True, help="Decrypt sealed vault secrets.")
@click.pass_context
def reconcile(ctx: click.Context, service_policy_id: str, envs: list, decrypt: bool) -> None:
    policies_dir = ctx.obj.get('policies_dir')
    if not policies_dir:
        raise click.UsageError("Policies directory must be specified via -d/--policies-dir option.")
    
    env_vars = {}
    for item in envs:
        if "=" not in item:
            raise click.UsageError(f"Environment variable '{item}' must be in KEY=VAL format.")
        k, v = item.split("=", 1)
        env_vars[k.strip()] = v.strip()

    try:
        reconciler = PolicyReconciler(policies_dir)
        reconciled = reconciler.reconcile(service_policy_id, env_vars)
        
        # Format the reconciled results
        secrets = reconciled.get("secrets", {})
        if decrypt:
            secrets = decrypt_dict_in_place(dict(secrets))
            
        result = {
            "secrets": secrets,
            "rules": reconciled.get("rules", [])
        }
    except Exception as e:
        click.echo(f"Reconciliation Error: {str(e)}", err=True)
        ctx.exit(1)
        
    click.echo("Successfully reconciled policy:")
    click.echo(json.dumps(result, indent=2))

@main.command()
@click.argument('service_policy_id')
@click.argument('resource')
@click.pass_context
def check(ctx: click.Context, service_policy_id: str, resource: str) -> None:
    policies_dir = ctx.obj.get('policies_dir')
    if not policies_dir:
        raise click.UsageError("Policies directory must be specified.")
    
    try:
        reconciler = PolicyReconciler(policies_dir)
        allowed = reconciler.is_allowed(service_policy_id, resource)
    except Exception as e:
        click.echo(f"Check Error: {str(e)}", err=True)
        ctx.exit(1)
        
    if allowed:
        click.echo("ACCESS ALLOWED")
        ctx.exit(0)
    else:
        click.echo("ACCESS DENIED")
        ctx.exit(2)

@main.command()
@click.argument('service_policy_id', required=False)
@click.option('-p', '--plugin', 'plugin_filter', type=str, help="Audit against a specific plugin.")
@click.option('-f', '--file', 'file_path', type=click.Path(exists=True, file_okay=True, dir_okay=False),
              help="Direct file to audit outside the main policy graph.")
@click.pass_context
def audit(ctx: click.Context, service_policy_id: str, plugin_filter: str, file_path: str) -> None:
    if file_path:
        if not plugin_filter:
            raise click.UsageError("Plugin (--plugin) must be specified when auditing a direct file.")
        if plugin_filter not in PLUGINS_MAP:
            raise click.UsageError(f"Plugin '{plugin_filter}' is not a recognized compliance plugin.")
            
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                file_data = json.load(f)
            plugin_instance = PLUGINS_MAP[plugin_filter]
            res = plugin_instance.check_plugin_compliance(file_data)
            click.echo(json.dumps(res, indent=2))
            if not res.get("compliant", True):
                ctx.exit(3)
            else:
                ctx.exit(0)
        except Exception as e:
            click.echo(f"Direct Audit Error: {str(e)}", err=True)
            ctx.exit(1)
            
    policies_dir = ctx.obj.get('policies_dir')
    if not policies_dir:
        raise click.UsageError("Policies directory must be specified.")
        
    if not service_policy_id:
        raise click.UsageError("SERVICE_POLICY_ID must be specified if not using --file.")
    
    try:
        reconciler = PolicyReconciler(policies_dir)
        mro = reconciler.get_mro(service_policy_id)
        
        # Merge all plugins configuration
        merged_plugins_config = {}
        for pid in reversed(mro):
            p_data = reconciler._load_policy(pid)
            for k in PLUGINS_MAP:
                if k in p_data:
                    merged_plugins_config[k] = p_data[k]
            p_cfg = p_data.get("plugins_config", {})
            for k, v in p_cfg.items():
                if k in PLUGINS_MAP:
                    merged_plugins_config[k] = v
                    
        # Filter plugin if specified
        plugins_to_check = {}
        if plugin_filter:
            if plugin_filter not in PLUGINS_MAP:
                raise click.UsageError(f"Plugin '{plugin_filter}' is not a recognized compliance plugin.")
            if plugin_filter in merged_plugins_config:
                plugins_to_check[plugin_filter] = merged_plugins_config[plugin_filter]
            else:
                plugins_to_check[plugin_filter] = {}
        else:
            plugins_to_check = merged_plugins_config
            
        if not plugins_to_check:
            click.echo("Audit completed successfully (no plugins configured for audit)")
            ctx.exit(0)

        any_non_compliant = False
        audit_results = []
        for plugin_name, plug_config in plugins_to_check.items():
            plug_instance = PLUGINS_MAP[plugin_name]
            res = plug_instance.check_plugin_compliance(plug_config)
            if res.get("compliant", True):
                audit_results.append((plugin_name, True, []))
            else:
                audit_results.append((plugin_name, False, res.get("findings", [])))
                any_non_compliant = True
    except Exception as e:
        click.echo(f"Audit Error: {str(e)}", err=True)
        ctx.exit(1)

    for plugin_name, compliant, findings in audit_results:
        if compliant:
            click.echo(f"Plugin '{plugin_name}': COMPLIANT")
        else:
            click.echo(f"Plugin '{plugin_name}': NON-COMPLIANT")
            for finding in findings:
                click.echo(f"  - {finding}")
                
    if any_non_compliant:
        ctx.exit(3)
    else:
        click.echo("Audit completed successfully")
        ctx.exit(0)

@main.command()
@click.argument('service_policy_id')
@click.option('--dot', is_flag=True, help="Export as Graphviz DOT format.")
@click.option('--format', 'fmt', type=click.Choice(['ascii', 'dot', 'cytoscape']), default='ascii',
              help="Format of graph output.")
@click.pass_context
def visualize(ctx: click.Context, service_policy_id: str, dot: bool, fmt: str) -> None:
    policies_dir = ctx.obj.get('policies_dir')
    if not policies_dir:
        raise click.UsageError("Policies directory must be specified.")
        
    try:
        reconciler = PolicyReconciler(policies_dir)
        visualizer = GraphVisualizer(reconciler.get_mro)
        
        if dot:
            fmt = 'dot'
            
        if fmt == 'dot':
            output_str = visualizer.export_dot_format(service_policy_id, reconciler._load_policy)
            click.echo(output_str)
        elif fmt == 'cytoscape':
            output_dict = visualizer.export_cytoscape_format(service_policy_id, reconciler._load_policy)
            click.echo(json.dumps(output_dict, indent=2))
        else:
            ascii_str = visualizer.format_mro_ascii(service_policy_id)
            click.echo(f"MRO Inheritance Tree for '{service_policy_id}'")
            click.echo(ascii_str)
    except Exception as e:
        click.echo(f"Visualize Error: {str(e)}", err=True)
        ctx.exit(1)

@main.command()
@click.argument('service_policy_id')
@click.option('-f', '--file', 'iac_file_path', required=True, type=click.Path(exists=True, file_okay=True, dir_okay=False),
              help="JSON configuration containing IaC resource statements.")
@click.pass_context
def scan(ctx: click.Context, service_policy_id: str, iac_file_path: str) -> None:
    """Scan and audit infrastructure resources from IaC plans."""
    policies_dir = ctx.obj.get('policies_dir')
    if not policies_dir:
        raise click.UsageError("Policies directory must be specified.")
        
    try:
        # Load baseline to reconcile (verify inheritance structure first)
        reconciler = PolicyReconciler(policies_dir)
        reconciler.reconcile(service_policy_id)
        
        with open(iac_file_path, "r", encoding="utf-8") as f:
            iac_data = json.load(f)
            
        # Compile resource dependency graph
        graph = ResourceGraph()
        resources = iac_data.get("resources", [])
        
        # Pass 1: add nodes
        for r in resources:
            r_id = r.get("id")
            r_type = r.get("type")
            r_props = r.get("properties", {})
            if r_id and r_type:
                graph.add_node(r_id, r_type, r_props)
                
        # Pass 2: add edges
        for r in resources:
            r_id = r.get("id")
            depends = r.get("depends_on", [])
            for dep in depends:
                graph.add_edge(r_id, dep)
                
        auditor = GraphAuditor()
        findings = auditor.audit_graph(graph)
        
        click.echo(json.dumps({"findings": findings}, indent=2))
        if findings:
            ctx.exit(3)
        else:
            ctx.exit(0)
    except Exception as e:
        click.echo(f"Scan Error: {str(e)}", err=True)
        ctx.exit(1)

cli = main

if __name__ == '__main__':
    main()
