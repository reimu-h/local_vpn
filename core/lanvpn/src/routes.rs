//! Route arithmetic. Android before API 33 has no `excludeRoute`, so excluded prefixes have to be
//! carved out of the included ones.

use ipnet::IpNet;

/// Returns `include` minus `exclude`, aggregated into the smallest list of CIDRs.
pub fn subtract(include: &[IpNet], exclude: &[IpNet]) -> Vec<IpNet> {
    let mut result: Vec<IpNet> = include.iter().map(|n| n.trunc()).collect();
    for ex in exclude.iter().map(|n| n.trunc()) {
        result = result.into_iter().flat_map(|net| subtract_one(net, ex)).collect();
    }
    IpNet::aggregate(&result)
}

fn subtract_one(net: IpNet, ex: IpNet) -> Vec<IpNet> {
    let same_family = matches!((net, ex), (IpNet::V4(_), IpNet::V4(_)) | (IpNet::V6(_), IpNet::V6(_)));
    if !same_family {
        return vec![net];
    }
    if ex.contains(&net) {
        return Vec::new();
    }
    if !net.contains(&ex) {
        // CIDR blocks are either nested or disjoint.
        return vec![net];
    }
    // `net` strictly contains `ex`: split it in two and recurse into the half that overlaps.
    let Ok(halves) = net.subnets(net.prefix_len() + 1) else {
        return vec![net];
    };
    halves.flat_map(|half| subtract_one(half, ex)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nets(list: &[&str]) -> Vec<IpNet> {
        list.iter().map(|s| s.parse().unwrap()).collect()
    }

    #[test]
    fn subtracts_lan_from_default_route() {
        let out = subtract(&nets(&["0.0.0.0/0"]), &nets(&["192.168.1.0/24"]));
        assert_eq!(out.len(), 24);
        let lan: IpNet = "192.168.1.0/24".parse().unwrap();
        assert!(out.iter().all(|n| !n.contains(&lan) && !lan.contains(n)));
        let probe: IpNet = "8.8.8.8/32".parse().unwrap();
        assert!(out.iter().any(|n| n.contains(&probe)));
    }

    #[test]
    fn ignores_other_family_and_disjoint() {
        let out = subtract(&nets(&["10.0.0.0/8", "::/0"]), &nets(&["192.168.0.0/16"]));
        assert_eq!(out, nets(&["10.0.0.0/8", "::/0"]));
    }

    #[test]
    fn full_exclusion() {
        assert!(subtract(&nets(&["10.1.0.0/16"]), &nets(&["10.0.0.0/8"])).is_empty());
    }

    #[test]
    fn multiple_exclusions() {
        let out = subtract(
            &nets(&["0.0.0.0/0"]),
            &nets(&["192.168.1.0/24", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32"]),
        );
        for ex in nets(&["192.168.1.7/32", "169.254.3.3/32", "239.1.1.1/32", "255.255.255.255/32"]) {
            assert!(!out.iter().any(|n| n.contains(&ex)), "{ex} still routed");
        }
        for inc in nets(&["1.1.1.1/32", "10.0.0.1/32", "192.168.2.1/32"]) {
            assert!(out.iter().any(|n| n.contains(&inc)), "{inc} not routed");
        }
    }
}
