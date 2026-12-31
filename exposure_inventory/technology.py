"""Suggests whether a system is IT or OT. Overrides always win."""

import re

OT_PORTS = {
    102: "Siemens S7 / IEC 61850", 502: "Modbus", 789: "Red Lion", 1089: "FOUNDATION Fieldbus",
    1090: "FOUNDATION Fieldbus", 1091: "FOUNDATION Fieldbus", 1911: "Niagara Fox", 1962: "PCWorx",
    2222: "EtherNet/IP", 2404: "IEC 60870-5-104", 4840: "OPC UA", 4911: "Niagara Fox (TLS)", 5094: "HART-IP",
    9600: "OMRON FINS", 18245: "GE SRTP", 19999: "DNP3 (TLS)", 20000: "DNP3", 34962: "PROFINET",
    34963: "PROFINET", 34964: "PROFINET", 44818: "EtherNet/IP", 47808: "BACnet",
}
OT_APPLICATION = re.compile(
    r"modbus|dnp3|bacnet|profinet|(^|-)cip(-|$)|ethernet-ip|iec-?60870|iec-?61850|iccp|opc-(ua|da)|siemens-s7|s7-?comm"
    r"|niagara-fox|hart-ip|omron-fins|fanuc|rockwell|schneider|mms-ics", re.IGNORECASE)
IT_PORTS = {22, 25, 53, 80, 443, 465, 587, 993, 995, 3389, 8080, 8443}
IT_APPLICATIONS = {"web-browsing", "ssl", "smtp", "dns", "ssh", "ms-rdp", "ftp", "sftp"}
# A rule that opens a wide range says nothing about what is listening.
WIDEST_MEANINGFUL_RANGE = 10


def suggest(rules, tags, config, has_web_presence=False):
    ot, it = [], []
    for rule in rules:
        ot += [f"zone '{z}'" for z in rule.to_zones if z in config.ot_zones]
        ot += [f"application '{a}'" for a in rule.applications if OT_APPLICATION.search(a)]
        it += [f"application '{a}'" for a in rule.applications if a in IT_APPLICATIONS]
        for protocol, first, last in rule.ports:
            if last - first >= WIDEST_MEANINGFUL_RANGE:
                continue
            for port in range(first, last + 1):
                if port in OT_PORTS:
                    ot.append(f"port {protocol}/{port} ({OT_PORTS[port]})")
                elif port in IT_PORTS:
                    it.append(f"port {protocol}/{port}")
    ot += [f"tag '{t}'" for t in tags if t in config.ot_tags]
    if ot:
        return {"type": "OT", "confirmed": False, "basis": list(dict.fromkeys(ot))}
    if has_web_presence:
        it.append("served through Akamai")
    if it:
        return {"type": "IT", "confirmed": False, "basis": list(dict.fromkeys(it))}
    return {"type": "unclassified", "confirmed": False, "basis": []}
