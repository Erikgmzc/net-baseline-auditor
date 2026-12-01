"""Perfiles de puertos TCP para auditorías rápidas en redes IT/OT."""

PORT_PROFILES: dict[str, dict[int, str]] = {
    "it": {
        22: "SSH",
        53: "DNS",
        80: "HTTP",
        139: "NetBIOS",
        443: "HTTPS",
        445: "SMB",
        3306: "MySQL",
        3389: "RDP",
        5432: "PostgreSQL",
        8000: "HTTP-Alt",
        8080: "HTTP-Proxy",
    },
    "ot": {
        22: "SSH",
        23: "Telnet (Inseguro)",
        80: "HTTP-HMI",
        102: "Siemens-S7",
        443: "HTTPS-HMI",
        502: "Modbus-TCP",
        1883: "MQTT",
        4840: "OPC-UA",
        20000: "DNP3",
        44818: "EtherNet/IP",
    },
}

# Perfil combinado sin duplicados
PORT_PROFILES["all"] = {**PORT_PROFILES["it"], **PORT_PROFILES["ot"]}


def parse_ports(profile: str, custom_ports: str | None = None) -> dict[int, str]:
    """Devuelve un diccionario {puerto: servicio} a partir de un perfil o lista manual."""
    if custom_ports:
        result: dict[int, str] = {}
        for raw in custom_ports.split(","):
            raw = raw.strip()
            if not raw:
                continue
            port = int(raw)
            if not (1 <= port <= 65535):
                raise ValueError(f"Puerto fuera de rango (1-65535): {port}")
            result[port] = PORT_PROFILES["all"].get(port, "unknown")
        return result

    if profile not in PORT_PROFILES:
        raise ValueError(f"Perfil no válido: {profile}. Usa: {', '.join(PORT_PROFILES)}")

    return dict(PORT_PROFILES[profile])