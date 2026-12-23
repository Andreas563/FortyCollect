"""Made-up FortiGate configurations. Nothing here comes from a real device."""
import os

SECRET = "SH2" + "0" * 40


def enc():
    # FortiOS salts these again for every export.
    return "ENC " + os.urandom(24).hex()


def header(model, ver, build, user="admin"):
    return f"#config-version={model}-{ver}-FW-build{build}-250101:opmode=0:vdom={{vd}}:user={user}\n#conf_file_ver=1\n#buildno={build}\n#global_vdom=1\n"


GLOBAL = """config system global
    set admintimeout 60
    set alias "{alias}"
    set hostname "{host}"
    set admin-sport {sport}
    set timezone "Europe/Copenhagen"
{extra}end
config system accprofile
    edit "prof_admin"
        set sysgrp read-write
    next
end
config system snmp community
    edit 1
        set name "LEAK-COMMUNITY"
    next
end
config system admin
    edit "admin"
        set accprofile "super_admin"
        set vdom "root"
        set password {pw}
    next
end
"""

INTERFACES = """config system interface
    edit "wan1"
        set vdom "root"
        set ip 198.51.100.2 255.255.255.252
        set allowaccess ping https ssh
        set type physical
        set role wan
    next
    edit "wan2"
        set vdom "root"
        set ip 203.0.113.2 255.255.255.252
        set allowaccess ping
        set type physical
        set role wan
    next
    edit "lan"
        set vdom "root"
        set ip 10.0.10.1 255.255.255.0
        set allowaccess ping https ssh http
        set type hard-switch
        set role lan
    next
    edit "fortilink"
        set vdom "root"
        set fortilink enable
        set ip 10.255.1.1 255.255.255.0
        set allowaccess ping fabric
        set type aggregate
        set member "a" "b"
    next
    edit "guest20"
        set vdom "{guest}"
        set ip 10.0.20.1 255.255.255.0
        set allowaccess ping
        set role lan
        set interface "fortilink"
        set vlanid 20
    next
    edit "b2b"
        set vdom "root"
        set type tunnel
        set interface "wan1"
    next
end
"""

OBJECTS = """config system sdwan
    set status enable
    config zone
        edit "virtual-wan-link"
        next
    end
    config members
        edit 1
            set interface "wan1"
            set gateway 198.51.100.1
        next
        edit 2
            set interface "wan2"
            set gateway 203.0.113.1
        next
    end
    config health-check
        edit "Internet"
            set server "9.9.9.9"
            set members 0
        next
    end
end
config firewall address
    edit "lan-net"
        set subnet 10.0.10.0 255.255.255.0
    next
    edit "old-server"
        set subnet 10.0.10.99 255.255.255.255
    next
    edit "web01"
        set subnet 10.0.10.20 255.255.255.255
    next
end
config firewall service custom
    edit "HTTPS"
        set tcp-portrange 443
    next
    edit "HTTP"
        set tcp-portrange 80
    next
    edit "ALL"
        set protocol IP
    next
end
config vpn ipsec phase1-interface
    edit "b2b"
        set interface "wan1"
        set peertype any
        set proposal aes128-sha1 3des-sha1
        set dhgrp 5 2
        set remote-gw 192.0.2.77
        set psksecret {pw}
    next
end
config vpn ipsec phase2-interface
    edit "b2b"
        set phase1name "b2b"
        set proposal aes128-sha1
    next
end
config firewall vip
    edit "web01-vip"
        set extip 198.51.100.2
        set mappedip "10.0.10.20"
        set extintf "wan1"
        set portforward enable
        set extport 443
        set mappedport 443
    next
end
config firewall policy
    edit 1
        set name "lan-out"
        set srcintf "lan"
        set dstintf "virtual-wan-link"
        set action accept
        set srcaddr "lan-net"
        set dstaddr "all"
        set schedule "always"
        set service "HTTPS" "HTTP"
        set logtraffic all
        set nat enable
    next
    edit 2
        set name "any-any"
        set srcintf "lan"
        set dstintf "wan1"
        set action accept
        set srcaddr "all"
        set dstaddr "all"
        set schedule "always"
        set service "ALL"
        set logtraffic disable
        set nat enable
    next
    edit 3
        set name "publish-web01"
        set srcintf "wan1"
        set dstintf "lan"
        set action accept
        set srcaddr "all"
        set dstaddr "web01-vip"
        set schedule "always"
        set service "HTTPS"
    next
    edit 4
        set name "old"
        set srcintf "lan"
        set dstintf "wan2"
        set action accept
        set srcaddr "all"
        set dstaddr "all"
        set schedule "always"
        set service "ALL"
        set status disable
    next
end
config router static
    edit 1
        set distance 1
        set sdwan-zone "virtual-wan-link"
    next
end
config switch-controller managed-switch
    edit "SW-CORE"
        set sn "S124FFTF00000001"
        set fsw-wan1-peer "fortilink"
        config ports
            edit "port1"
                set vlan "lan"
            next
            edit "port2"
                set vlan "guest20"
            next
            edit "port23"
                set vlan "lan"
                set allowed-vlans "guest20"
            next
        end
    next
    edit "SW-EDGE"
        set sn "S108FFTF00000002"
        set fsw-wan1-peer "fortilink"
        config ports
            edit "port1"
                set vlan "lan"
            next
        end
    next
end
config wireless-controller vap
    edit "corp"
        set ssid "Demo-Corp"
        set security wpa2-only-personal
        set passphrase {pw}
    next
end
config wireless-controller wtp-profile
    edit "FAP231F-default"
        config platform
            set type 231F
        end
        config radio-1
            set band 802.11ax-2G
            set channel "1" "6" "11"
        end
        config radio-2
            set band 802.11ax-5G
            set channel-bonding 80MHz
        end
    next
end
config wireless-controller wtp
    edit "FP231FTF00000001"
        set admin enable
        set name "AP-Reception"
        set wtp-profile "FAP231F-default"
    next
    edit "FP231FTF00000002"
        set admin enable
        set name "AP-Warehouse"
        set wtp-profile "FAP231F-default"
    next
end
"""

HA = """config system ha
    set group-name "demo-ha"
    set mode a-p
    set hbdev "ha1" 50
    set session-pickup enable
    set priority 200
end
"""

VERSIONS = {
    "7.4": dict(ver="7.4.8", build="2795", model="FGT60F", number="60F", host="fw-office", alias="Demo office", serial="FGT60FTK00000001", sport=443, extra="", vdoms=False, ha=False, banner=True),
    "7.6": dict(ver="7.6.6", build="3652", model="FG100F", number="100F", host="fw-campus", alias="Demo campus", serial="FG100FTK00000002", sport=8443, extra="    set vdom-mode multi-vdom\n", vdoms=True, ha=False, banner=False),
    "8.0": dict(ver="8.0.1", build="0167", model="FG120G", number="120G", host="fw-dc", alias="Demo DC", serial="FG120GTK00000003", sport=443, extra="", vdoms=False, ha=True, banner=False),
}


def config(d, added=""):
    """The backup text. `added` is configuration created over the CLI."""
    pw = enc()
    glob = GLOBAL.format(alias=d["alias"], host=d["host"], sport=d["sport"], extra=d["extra"], pw=pw)
    intf = INTERFACES.format(guest="guest" if d["vdoms"] else "root")
    ha = HA if d["ha"] else ""
    head = header(d["model"], d["ver"], d["build"])
    objects = OBJECTS.replace("{pw}", pw)
    if not d["vdoms"]:
        return head.format(vd=0) + glob + intf + ha + added + objects
    guest = """config firewall policy
    edit 1
        set name "guest-out"
        set srcintf "guest20"
        set dstintf "wan2"
        set action accept
        set srcaddr "all"
        set dstaddr "all"
        set schedule "always"
        set service "ALL"
        set nat enable
    next
end
"""
    return (head.format(vd=1) + "\nconfig vdom\nedit root\nnext\nedit guest\nnext\nend\n\nconfig global\n" + glob + intf + added
            + "end\n\nconfig vdom\nedit root\n" + objects + "end\n\nconfig vdom\nedit guest\n" + guest + "end\n")
