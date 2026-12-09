//! Graph validation checks executed during [`ServiceCollection::build`](crate::ServiceCollection::build).

use std::any::TypeId;
use std::collections::{HashMap, HashSet};

use dill::{BuilderExt, Catalog, CatalogWeakRef};

fn providers(catalog: &Catalog, interface: TypeId) -> Vec<TypeId> {
    catalog
        .builders()
        .filter(|builder| {
            builder.instance_type().id == interface
                || builder.interfaces_contain_type_id(&interface)
        })
        .map(|builder| builder.instance_type().id)
        .collect()
}

/// Validates dependency forms and single-value cardinality across all builders.
pub(crate) fn check_dependencies(catalog: &Catalog) -> anyhow::Result<()> {
    for builder in catalog.builders() {
        let consumer = builder.instance_type().name;
        for dependency in builder.dependencies_get_all() {
            anyhow::ensure!(
                !dependency.is_bound,
                "{consumer} binds an opaque dependency override for {}",
                dependency.iface.name
            );
            anyhow::ensure!(
                dependency.iface.id != TypeId::of::<Catalog>()
                    && dependency.iface.id != TypeId::of::<CatalogWeakRef>(),
                "{consumer} injects {} directly; inject concrete dependencies instead",
                dependency.iface.name
            );
            let spec = dependency.spec.name;
            if spec.starts_with("dill::specs::AllOf<") {
                continue;
            }
            let count = providers(catalog, dependency.iface.id).len();
            if spec.starts_with("dill::specs::Maybe<dill::specs::OneOf<") {
                anyhow::ensure!(
                    count <= 1,
                    "{consumer} accepts at most one {}, but {count} registrations provide it",
                    dependency.iface.name
                );
            } else if spec.starts_with("dill::specs::OneOf<") {
                anyhow::ensure!(
                    count == 1,
                    "{consumer} requires one {}, but {count} registrations provide it",
                    dependency.iface.name
                );
            } else {
                anyhow::bail!(
                    "{consumer} uses unsupported dependency specification {}",
                    dependency.spec.name
                );
            }
        }
    }
    Ok(())
}

/// Rejects dependency cycles across all registered builders.
pub(crate) fn check_cycles(catalog: &Catalog) -> anyhow::Result<()> {
    let edges: HashMap<TypeId, (&'static str, Vec<TypeId>)> = catalog
        .builders()
        .map(|builder| {
            let targets = builder
                .dependencies_get_all()
                .iter()
                .flat_map(|dependency| providers(catalog, dependency.iface.id))
                .collect();
            (builder.instance_type().id, (builder.instance_type().name, targets))
        })
        .collect();
    let mut finished = HashSet::new();
    for start in edges.keys() {
        visit(*start, &edges, &mut Vec::new(), &mut finished)?;
    }
    Ok(())
}

fn visit(
    node: TypeId,
    edges: &HashMap<TypeId, (&'static str, Vec<TypeId>)>,
    path: &mut Vec<TypeId>,
    finished: &mut HashSet<TypeId>,
) -> anyhow::Result<()> {
    if finished.contains(&node) {
        return Ok(());
    }
    let Some((name, targets)) = edges.get(&node) else {
        return Ok(());
    };
    anyhow::ensure!(!path.contains(&node), "Service {name} has a dependency cycle");
    path.push(node);
    for target in targets {
        visit(*target, edges, path, finished)?;
    }
    path.pop();
    finished.insert(node);
    Ok(())
}
