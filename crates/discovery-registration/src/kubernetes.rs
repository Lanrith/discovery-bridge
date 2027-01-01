//! Read-only Service adapter. The router still validates every VIP against its own policy.
use super::{Entry, Read};
use anyhow::{Context, Result, ensure};
use k8s_openapi::{
    api::{core::v1::Service, discovery::v1::EndpointSlice},
    apimachinery::pkg::util::intstr::IntOrString,
};
use kube::{Api, Client, api::ListParams};
use std::{collections::BTreeSet, net::IpAddr};

pub async fn read(
    client: Client,
    namespace: &str,
    name: &str,
    template: Entry,
    issued: u64,
) -> Result<Read> {
    let services: Api<Service> = Api::namespaced(client.clone(), namespace);
    let slices: Api<EndpointSlice> = Api::namespaced(client, namespace);
    let Some(before) = services.get_opt(name).await? else {
        return Ok(Read::Revoked);
    };
    let list = slices
        .list(
            &ListParams::default()
                .labels(&format!("kubernetes.io/service-name={name}"))
                .limit(256),
        )
        .await?;
    ensure!(
        list.metadata.continue_.is_none_or(|v| v.is_empty()),
        "incomplete list"
    );
    let Some(after) = services.get_opt(name).await? else {
        return Ok(Read::Revoked);
    };
    if before.metadata.uid != after.metadata.uid {
        return Ok(Read::Revoked);
    }
    ensure!(
        before.spec == after.spec && before.status == after.status,
        "changed Service"
    );
    evaluate(namespace, name, &after, &list.items, template, issued)
}
pub fn evaluate(
    namespace: &str,
    name: &str,
    svc: &Service,
    slices: &[EndpointSlice],
    mut e: Entry,
    issued: u64,
) -> Result<Read> {
    let uid = svc.metadata.uid.as_deref().context("missing UID")?;
    let spec = svc.spec.as_ref().context("missing spec")?;
    if svc.metadata.deletion_timestamp.is_some()
        || svc.metadata.namespace.as_deref() != Some(namespace)
        || svc.metadata.name.as_deref() != Some(name)
        || spec.type_.as_deref() != Some("LoadBalancer")
        || spec.publish_not_ready_addresses == Some(true)
        || uid != e.resource
    {
        return Ok(Read::Revoked);
    }
    let protocol = if e.service.ends_with("._tcp") {
        "TCP"
    } else {
        "UDP"
    };
    let ports: Vec<_> = spec
        .ports
        .iter()
        .flatten()
        .filter(|p| {
            p.name.as_deref() == Some(&e.port_id)
                && p.protocol.as_deref().unwrap_or("TCP") == protocol
        })
        .collect();
    let [port] = ports.as_slice() else {
        return Ok(Read::Revoked);
    };
    e.port = port.port.try_into()?;
    let mut ready = BTreeSet::new();
    let mut backends = BTreeSet::new();
    for slice in slices {
        if slice.metadata.namespace.as_deref() != Some(namespace)
            || slice.metadata.deletion_timestamp.is_some()
            || !slice
                .metadata
                .labels
                .as_ref()
                .and_then(|l| l.get("kubernetes.io/service-name"))
                .is_some_and(|s| s == name)
            || !slice.metadata.owner_references.iter().flatten().any(|r| {
                r.uid == uid && r.name == name && r.kind == "Service" && r.api_version == "v1"
            })
        {
            continue;
        }
        let matches = slice
            .ports
            .iter()
            .flatten()
            .filter(|p| {
                p.name.as_deref() == Some(&e.port_id)
                    && p.protocol.as_deref().unwrap_or("TCP") == protocol
                    && p.port.is_some_and(|n| {
                        (1..=65535).contains(&n)
                            && match port.target_port.as_ref() {
                                Some(IntOrString::Int(t)) => *t == n,
                                Some(IntOrString::String(s)) => !s.is_empty(),
                                None => n == port.port,
                            }
                    })
            })
            .count()
            == 1;
        for ep in &slice.endpoints {
            for address in &ep.addresses {
                let ip: IpAddr = address.parse()?;
                backends.insert(ip);
                if matches
                    && slice.address_type == if ip.is_ipv4() { "IPv4" } else { "IPv6" }
                    && ep.conditions.as_ref().is_some_and(|c| {
                        c.ready == Some(true)
                            && c.serving != Some(false)
                            && c.terminating != Some(true)
                    })
                {
                    ready.insert(ip.is_ipv4());
                }
            }
        }
    }
    let vips: BTreeSet<IpAddr> = svc
        .status
        .iter()
        .flat_map(|s| &s.load_balancer)
        .flat_map(|lb| lb.ingress.iter().flatten())
        .filter_map(|ingress| ingress.ip.as_ref()?.parse().ok())
        .collect();
    e.addresses.retain(|v| {
        vips.contains(v)
            && ready.contains(&v.is_ipv4())
            && !backends.contains(v)
            && !spec
                .cluster_ips
                .iter()
                .flatten()
                .any(|a| a == &v.to_string())
            && spec.cluster_ip.as_deref() != Some(&v.to_string())
    });
    if e.addresses.is_empty() {
        return Ok(Read::Revoked);
    }
    e.ready = true;
    e.issued = issued;
    e.expires = issued + 15000;
    Ok(Read::Ready(Box::new(e)))
}
