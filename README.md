# smrt

A utility to configure your TP-Link Easy Smart Switch
on Linux or Mac OS X. This tool is written in Python.

Supposedly supported switches:

* TL-SG105E (tested)
* TL-SG108E (tested)
* TL-SG108PE
* TL-SG1016DE (tested)
* TL-SG1024DE

Needs Python 3.8 or newer and no other packages.

## Discover switches

### Simple discovery

```
$ ./discovery.py
```

### Multiple interfaces

If more than one interface can be used, the error message gives the list:

```
Error: found 2 usable interfaces. Use -i or --interface to specify the name
Interfaces:
    enp3s0 192.168.9.36
    virbr0 192.168.122.1
```

### Default output

Give the right interface:
```
$ ./discovery.py -i enp3s0
```

Output (found 2 switches):
```
192.168.9.36
ba:ff:ee:ff:ac:ee
(1, 'type', 'TL-SG108E')
(2, 'hostname', 'sg108ev4')
(3, 'mac', '01:01:01:01:01:01')
(7, 'firmware', '1.0.0 Build 20181120 Rel.40749')
(8, 'hardware', 'TL-SG108E 4.0')
(9, 'dhcp', 'off')
(4, 'ip_addr', '192.168.9.202')
(5, 'ip_mask', '255.255.255.0')
(6, 'gateway', '192.168.9.1')
(13, 'auto_save', 'on')
----------------
(1, 'type', 'TL-SG108E')
(2, 'hostname', 'sg108ev1')
(3, 'mac', '02:02:02:02:02:02')
(7, 'firmware', '1.1.2 Build 20141017 Rel.50749')
(8, 'hardware', 'TL-SG108E 1.0')
(9, 'dhcp', 'off')
(4, 'ip_addr', '192.168.9.203')
(5, 'ip_mask', '255.255.255.0')
(6, 'gateway', '192.168.9.1')
```

### Command output with -c

With switch `-c` or `--command`, output gives the syntax for using smrt with right arguments

```
$ ./discovery.py -i enp3s0 -c
./smrt.py -i enp3s0 --switch-mac 01:01:01:01:01:01
./smrt.py -i enp3s0 --switch-mac 02:02:02:02:02:02
```

### Alias

After discovery, setting a shell alias reduces command size

```
$ alias smrt='~/smrt/smrt.py -i eth0'
```

## smrt.py

```
$ export SMRT_PASSWORD=...          # or wait for the prompt
$ ./smrt.py -i enp3s0 check         # reads everything, changes nothing
$ ./smrt.py -i enp3s0 -n port 3 --speed 100full --flow off   # -n: dry run
```

Options before the command: `-i` interface, `-s` MAC of the switch (only needed
if there are several), `-u`/`-p` login, `-n` dry run, `-y` do not ask,
`--save` save after the change. Every command without arguments shows the
current state; `./smrt.py COMMAND -h` explains the arguments.

| Command | Example |
| --- | --- |
| `info`, `ports`, `stats`, `pvid` | show only |
| `port` | `port 2,5-8 --state on --speed auto --flow off` |
| `lag` | `lag 1 --ports 1,2`, `lag 1 --delete` |
| `igmp` | `igmp on --suppression off` |
| `loop` | `loop on` |
| `mirror` | `mirror --to 8 --ingress 1 --egress 1`, `mirror --off` |
| `cable` | `cable 3`, `cable 1-8` |
| `vlan-mode` | `vlan-mode 8021q` (`off`, `port`, `mtu --uplink 1`) |
| `vlan` | `vlan --vlan 20 --name IoT --member 1,5,6 --tagged 1 --pvid 5,6`, `vlan --vlan 20 --delete` |
| `port-vlan` | `port-vlan 2 --ports 6,7`, `port-vlan 2 --delete` |
| `qos` | `qos --mode port --ports 3 --priority 4` |
| `bandwidth` | `bandwidth 3 --ingress 10240 --egress 0` (kbit/s, 0 = unlimited) |
| `storm` | `storm 4 --types broadcast multicast --rate 640`, `storm 4 --off` |
| `hostname` | `hostname sw-cellar` |
| `ip` | `ip --address 192.168.1.2 --mask 255.255.255.0 --gateway 192.168.1.1`, `ip --dhcp on` |
| `passwd` | asks for the new password |
| `save`, `reboot`, `backup FILE` | |
| `scan` | `scan`, `scan --all`: which numbers does the switch answer? Reads only. `-H` for readable text |
| `get` | raw value by name or number: `get mirror`, `get 8707`, `get -H vlan` |

The long options of earlier versions (`--vlan_name`, `--vlan_member`,
`--vlan_tagged`, `--vlan_pvid`) still work. `--member` and `--tagged` replace the
whole list; `--tagged none` removes all tags.

### Who can see the login

Requests go directly to the IP address of the switch, only discovery is
broadcast. If the switch has an address in another network or does not answer
there, `smrt.py` warns and broadcasts the requests, as earlier versions always
did (`-b` forces this). Replies are always broadcast by the switch, but do not
contain the login. The encryption uses a publicly known key, so do not use the
password of the switch anywhere else. Debug output (`-l debug`) does not show the
login.

### What is verified

The value layouts come from
[escp-go](https://github.com/davidlukac/escp-go/blob/main/PROTOCOL.md), where
they were verified on a TL-SG108E v6; the password change follows
[rgl's captures](https://github.com/rgl/ansible-collection-tp-link-easy-smart-switch).
Run `check` first on other hardware. A setting whose format differs is not written,
and after each write the value is read back and compared.

Tested on a TL-SG108E v1 (firmware 1.1.2 Build 20141017): `check` knows the
format of every setting except the IGMP report suppression, which this switch
does not have. `scan --all` found no unknown setting; LED switch (12) and
management VLAN (11) of newer models do not answer. These commands work, and
saved settings survive a power cycle: `cable`, `loop`, `save`, `vlan-mode 8021q`,
`vlan` (tagged), `port`, `bandwidth`, `storm`, `mirror`, `qos --priority`, `reboot`,
`backup`. The other write commands were not tried there.

`backup` downloads the config over UDP and retries a few times, because single
packets get lost (often on a TL-SG108E v1). The cable test follows
[pull request 12](https://github.com/philippechataignon/smrt/pull/12).
Not implemented, because a mistake can make the switch unusable: restore of a configuration,
factory reset (use the button), firmware upgrade.

TL-SG108E v1, according to its manual: two or more mirrored ports only with
`--ingress`; QoS modes `port` and `8021p` only; VLAN 1 cannot be changed;
changes are lost on reboot unless they are saved.

### Code and tests

| File | Content |
| --- | --- |
| `smrt.py` | arguments, connection, errors |
| `commands.py` | what the commands do and print |
| `switch.py` | reading, writing and verifying settings |
| `describe.py` | values as text |
| `settings.py` | numbers, names, layouts, error codes |
| `network.py`, `interfaces.py` | sockets, matching of replies, network interfaces |
| `protocol.py`, `binary.py` | packets, encryption, conversions |
| `discovery.py`, `tp_analyse.py` | list switches, show traffic |

```
$ python3 -m unittest discover -s tests
```

runs against a simulated switch (`tests/fake_switch.py`), no hardware needed.
