#[cfg(windows)]
mod backend {
    pub use crate::network::win_api::{
        enumerate_networks, get_interface_octets, icmp_ping, local_hostname, read_arp_table,
        reverse_dns_lookup, send_arp_probe,
    };
}

#[cfg(target_os = "linux")]
mod backend {
    pub use crate::network::linux_api::{
        enumerate_networks, get_interface_octets, icmp_ping, local_hostname, read_arp_table,
        reverse_dns_lookup, send_arp_probe,
    };
}

pub use backend::*;
