"""
contract_analyzer.py
Analiza cualquier contrato Solidity con Slither.
Cubre tokens Y contratos generales: DeFi, DAOs, NFTs, multisig, etc.
"""

import json
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class ContractAnalysis:
    # Nivel general
    risk_level: str = "Desconocido"  # Bajo / Medio / Alto
    recommended: bool = True
    contract_type: str = "Desconocido"  # Token / DeFi / NFT / DAO / General

    # Categorías de vulnerabilidad
    has_reentrancy: bool = False
    has_access_control: bool = False  # problema de control de acceso
    has_arithmetic: bool = False  # overflow/underflow
    has_unchecked_calls: bool = False  # llamadas externas sin verificar
    has_dangerous_delegatecall: bool = False
    has_selfdestruct: bool = False
    has_oracle_manipulation: bool = False
    has_front_running: bool = False
    has_dos: bool = False  # denial of service
    has_flash_loan_risk: bool = False
    has_timestamp_dep: bool = False  # dependencia de block.timestamp

    # Features (no siempre son riesgo, depende del contexto)
    owner_critical_perms: bool = False
    ownership_renounced: bool = False
    is_upgradeable: bool = False
    can_mint: bool = False
    can_burn: bool = False
    can_pause: bool = False
    has_blacklist: bool = False
    possible_honeypot: bool = False

    # Hallazgos estructurados por severidad
    findings: dict = field(
        default_factory=lambda: {
            "critical": [],
            "high": [],
            "medium": [],
            "low": [],
            "info": [],
        }
    )

    risks: list[str] = field(default_factory=list)
    details: dict = field(default_factory=dict)
    error: str | None = None

    def summary(self) -> dict:
        """
        Funcion de resumen para mostrar al usuario final.
        """
        emoji = {"Bajo": "🟢", "Medio": "🟡", "Alto": "🔴"}.get(self.risk_level, "⚪")

        vuln_flags = {
            "🔄 Reentrancia": self.has_reentrancy,
            "🔑 Falla de control de acceso": self.has_access_control,
            "➕ Overflow aritmético": self.has_arithmetic,
            "📞 Llamadas externas sin verificar": self.has_unchecked_calls,
            "🪞 Delegatecall peligroso": self.has_dangerous_delegatecall,
            "💣 Autodestrucción (selfdestruct)": self.has_selfdestruct,
            "🔮 Manipulación de oracle": self.has_oracle_manipulation,
            "🏃 Riesgo de front-running": self.has_front_running,
            "🚫 Denegación de servicio": self.has_dos,
            "⚡ Riesgo flash loan": self.has_flash_loan_risk,
            "⏱️  Dependencia de timestamp": self.has_timestamp_dep,
        }

        feature_flags = {
            "🪙 Puede mintear": self.can_mint,
            "🔥 Puede quemar": self.can_burn,
            "⏸️  Puede pausar": self.can_pause,
            "🚫 Tiene blacklist": self.has_blacklist,
            "👑 Owner con permisos críticos": self.owner_critical_perms,
            "🔓 Ownership renunciado": self.ownership_renounced,
            "🔄 Es upgradeable": self.is_upgradeable,
            "🍯 Posible honeypot": self.possible_honeypot,
        }

        out = {
            f"{emoji} Nivel de riesgo": self.risk_level,
            "📄 Tipo de contrato": self.contract_type,
            "✅ Uso recomendado": "Sí" if self.recommended else "No",
        }

        # Solo muestra vulnerabilidades que están presentes
        active_vulns = [k for k, v in vuln_flags.items() if v]
        out["🛡️  Vulnerabilidades detectadas"] = active_vulns or ["Ninguna"]

        # Features siempre se muestran
        out.update({k: ("Sí" if v else "No") for k, v in feature_flags.items()})

        # Hallazgos por severidad (solo los que tienen contenido)
        for sev in ("critical", "high", "medium"):
            items = self.findings[sev]
            if items:
                label = {
                    "critical": "🚨 Crítico",
                    "high": "🔴 Alto",
                    "medium": "🟡 Medio",
                }[sev]
                out[label] = items

        return out


def _detect_pragma(sol_path: str) -> str:
    """
    Detecta la versión de solidity en un archivo.
    """
    content = Path(sol_path).read_text(encoding="utf-8", errors="ignore")
    m = re.search(r"pragma solidity\s+[^0-9]*(\d+\.\d+\.\d+)", content)
    if m:
        return m.group(1)
    m = re.search(r"pragma solidity\s+[^\d]*(\d+\.\d+)", content)
    if m:
        return m.group(1) + ".0"
    return "0.8.0"


def _ensure_solc(version: str) -> None:
    """
    Asegura que la versión de solc esté instalada.
    """
    if (
        subprocess.run(["solc-select", "--version"], capture_output=True).returncode
        != 0
    ):
        subprocess.run(
            [sys.executable, "-m", "pip", "install", "solc-select", "-q"], check=True
        )

    installed = subprocess.run(
        ["solc-select", "versions"], capture_output=True, text=True
    ).stdout
    if version not in installed:
        print(f"[+] Instalando solc {version}...")
        subprocess.run(["solc-select", "install", version], check=True)

    subprocess.run(["solc-select", "use", version], check=True)


def _run_slither(sol_path: str) -> dict:
    """
    Ejecuta Slither en un archivo Solidity y devuelve el resultado.
    """
    result = subprocess.run(
        ["slither", sol_path, "--json", "-", "--ignore-compile"],
        capture_output=True,
        text=True,
    )
    for output in (result.stdout, result.stderr):
        try:
            return json.loads(output)
        except json.JSONDecodeError:
            continue
    return {"success": False, "raw_stderr": result.stderr}


# Mapa completo de detectores Slither
# Formato: check_id -> (campo_en_analysis | None, descripcion_humana, severidad_override | None)

_DETECTOR_MAP: dict[str, tuple[str | None, str, str | None]] = {
    #  Reentrancia
    "reentrancy-eth": (
        "has_reentrancy",
        "Reentrancia: un atacante puede retirar ETH múltiples veces",
        "high",
    ),
    "reentrancy-no-eth": (
        "has_reentrancy",
        "Reentrancia: manipulación de estado sin ETH",
        "medium",
    ),
    "reentrancy-benign": ("has_reentrancy", "Reentrancia benigna detectada", "low"),
    "reentrancy-events": (
        "has_reentrancy",
        "Reentrancia afecta orden de eventos",
        "low",
    ),
    #  Control de acceso
    "suicidal": (
        "has_access_control",
        "Cualquiera puede destruir el contrato (selfdestruct sin protección)",
        "critical",
    ),
    "arbitrary-send-eth": (
        "has_access_control",
        "Cualquiera puede enviar ETH arbitrariamente",
        "high",
    ),
    "arbitrary-send-erc20": (
        "has_access_control",
        "Cualquiera puede transferir tokens ERC20 de otros",
        "high",
    ),
    "tx-origin": (
        "has_access_control",
        "Usa tx.origin para autenticación (bypasseable)",
        "medium",
    ),
    "protected-vars": (
        "has_access_control",
        "Variables protegidas modificadas sin autorización",
        "high",
    ),
    "unprotected-upgrade": (
        "is_upgradeable",
        "Función de upgrade sin control de acceso",
        "critical",
    ),
    "missing-zero-check": (
        None,
        "Falta verificación de dirección cero (address(0))",
        "low",
    ),
    #  Aritmética
    "tautology": (
        "has_arithmetic",
        "Condición siempre verdadera/falsa (lógica incorrecta)",
        "medium",
    ),
    "integer-overflow": (
        "has_arithmetic",
        "Posible overflow/underflow en operaciones enteras",
        "high",
    ),
    "divide-before-multiply": (
        "has_arithmetic",
        "División antes de multiplicación: pérdida de precisión",
        "medium",
    ),
    "incorrect-equality": (
        "has_arithmetic",
        "Comparación exacta peligrosa (ej: balance == X)",
        "medium",
    ),
    #  Llamadas externas
    "unchecked-lowlevel": (
        "has_unchecked_calls",
        "Llamada de bajo nivel sin verificar el resultado",
        "medium",
    ),
    "unchecked-send": (
        "has_unchecked_calls",
        "send() sin verificar si tuvo éxito",
        "medium",
    ),
    "unchecked-transfer": (
        "has_unchecked_calls",
        "transfer de ERC20 sin verificar retorno",
        "medium",
    ),
    "return-bomb": (
        "has_unchecked_calls",
        "Contrato externo puede hacer fallar el caller con returndata gigante",
        "medium",
    ),
    "low-level-calls": (
        "has_unchecked_calls",
        "Uso de call/delegatecall/send de bajo nivel",
        "low",
    ),
    "calls-loop": (
        "has_dos",
        "Llamadas externas dentro de un loop (riesgo de DoS)",
        "medium",
    ),
    "msg-value-loop": ("has_dos", "msg.value usado dentro de un loop", "high"),
    #  Delegatecall
    "controlled-delegatecall": (
        "has_dangerous_delegatecall",
        "delegatecall con destino controlable por usuario",
        "high",
    ),
    "delegatecall-loop": (
        "has_dangerous_delegatecall",
        "delegatecall dentro de un loop",
        "high",
    ),
    #  Autodestrucción
    "backdoor": ("has_selfdestruct", "Backdoor detectado en el contrato", "critical"),
    #  Dependencias de entorno
    "timestamp": (
        "has_timestamp_dep",
        "Lógica depende de block.timestamp (manipulable por mineros)",
        "low",
    ),
    "weak-prng": (
        "has_front_running",
        "Número pseudo-aleatorio débil (predecible)",
        "high",
    ),
    "bad-prng": (
        "has_front_running",
        "RNG inseguro basado en variables de bloque",
        "high",
    ),
    #  DoS
    "locked-ether": (
        "has_dos",
        "ETH puede quedar atrapado permanentemente en el contrato",
        "medium",
    ),
    "denial-of-service": (
        "has_dos",
        "Función puede quedar bloqueada por actor malicioso",
        "high",
    ),
    #  Oracles / precios
    "price-manipulation": (
        "has_oracle_manipulation",
        "Precio puede ser manipulado en el mismo bloque (flash loan)",
        "critical",
    ),
    "spot-price-manipulation": (
        "has_oracle_manipulation",
        "Usa precio spot de DEX como oracle (manipulable)",
        "high",
    ),
    #  Upgradeability
    "uninitialized-local": (None, "Variable local no inicializada", "medium"),
    "uninitialized-state": (None, "Variable de estado no inicializada", "high"),
    "uninitialized-storage": (None, "Puntero de storage no inicializado", "high"),
    "variable-scope": (None, "Variable usada fuera de su scope esperado", "low"),
    "shadowing-state": (None, "Variable local oculta una variable de estado", "medium"),
    "shadowing-abstract": (None, "Variable oculta una declaración abstracta", "low"),
    "shadowing-builtin": (None, "Variable oculta un builtin de Solidity", "low"),
    "storage-array": (None, "Escritura insegura en array de storage", "medium"),
    #  Visibilidad / exposición
    "suicidal": (
        "has_selfdestruct",
        "selfdestruct accesible sin restricciones",
        "critical",
    ),
    "events-access": (None, "Cambios de control de acceso sin emitir eventos", "low"),
    "events-maths": (None, "Operaciones aritméticas clave sin eventos", "low"),
    "incorrect-modifier": (
        "has_access_control",
        "Modifier que no revierte ni ejecuta _; siempre pasa",
        "medium",
    ),
    "function-init-state": (
        None,
        "Función usada para inicializar estado (riesgo si no hay control)",
        "low",
    ),
    #  Tokens específicos
    "erc20-interface": (None, "Interfaz ERC20 no estándar", "medium"),
    "erc721-interface": (None, "Interfaz ERC721 no estándar", "medium"),
    "erc20-indexed": (None, "Evento ERC20 sin parámetros indexed", "low"),
    "missing-inheritance": (
        None,
        "Herencia faltante respecto a la interfaz declarada",
        "medium",
    ),
    "unused-return": (
        "has_unchecked_calls",
        "Valor de retorno de función externa ignorado",
        "medium",
    ),
    #  Misceláneos
    "constant-function-asm": (
        None,
        "Función marcada como view/pure usa ensamblador",
        "medium",
    ),
    "constant-function-state": (None, "Función view/pure modifica estado", "high"),
    "controlled-array-length": (
        "has_dos",
        "Longitud de array controlable externamente",
        "high",
    ),
    "dead-code": (None, "Código inalcanzable detectado", "info"),
    "cyclomatic-complexity": (None, "Función con alta complejidad ciclomática", "info"),
    "incorrect-using-for": (None, "Uso incorrecto de 'using for'", "low"),
    "abiencoderv2-array": (None, "Bug conocido con arrays en ABIEncoderV2", "high"),
    "arbitrary-send-erc20-permit": (
        "has_access_control",
        "permit() puede ser abusado para transferir tokens",
        "high",
    ),
    "encode-packed-collision": (
        None,
        "abi.encodePacked con tipos variables puede causar colisiones",
        "high",
    ),
    "msg-value-loop": ("has_dos", "msg.value reutilizado en loop", "high"),
    "tautology": (None, "Comparación siempre verdadera o falsa", "medium"),
    "void-cst": (None, "Constructor vacío en clase base", "info"),
}


#  Patrones de código fuente
_P_MINT = re.compile(r"\bmint\b", re.I)
_P_BURN = re.compile(r"\bburn\b", re.I)
_P_PAUSE = re.compile(r"\bpaus(e|able|ed)\b", re.I)
_P_BLACKLIST = re.compile(r"\b(blacklist|blocklist|banned|frozen)\b", re.I)
_P_OWNER = re.compile(
    r"\b(onlyOwner|onlyAdmin|onlyRole|restricted|onlyGovernance|onlyModerator)\b", re.I
)
_P_RENOUNCE = re.compile(r"\b(renounceOwnership|renounced)\b", re.I)
_P_UPGRADE = re.compile(
    r"\b(upgradeable|UUPSUpgradeable|TransparentUpgradeableProxy|_upgrade|upgradeTo)\b",
    re.I,
)
_P_FLASH = re.compile(r"\b(flashLoan|flashSwap|onFlashLoan)\b", re.I)
_P_ORACLE = re.compile(
    r"\b(getPrice|latestAnswer|slot0|getReserves|TWAP|priceFeed)\b", re.I
)
_P_SELFD = re.compile(r"\bselfdestruct\b", re.I)
_P_DELEGATEC = re.compile(r"\bdelegatecall\b", re.I)
# Patrones para clasificación de tipo de contrato.
# Usamos señales fuertes (propias del contrato) y débiles (pueden aparecer en interfaces).
# Las señales fuertes son patrones que solo aparecen en la lógica real del contrato.

# Token: tiene funciones propias de un token ERC20/ERC721 implementadas (no solo llamadas)
_P_TOKEN_STRONG = re.compile(
    r"\b(function\s+transfer|function\s+approve|function\s+transferFrom"
    r"|function\s+totalSupply|function\s+balanceOf|_mint\s*\(|_burn\s*\("
    r"|mapping.*balances|mapping.*_balances|ERC20\s*\{|is\s+ERC20)\b",
    re.I,
)
# DeFi: interacción con protocolos externos, pools, dividendos
_P_DEFI_STRONG = re.compile(
    r"\b(\.buy\s*\(|\.sell\s*\(|\.reinvest\s*\(|\.withdraw\s*\("
    r"|swap|liquidity|pool|stake|yield|vault|borrow|lend|collateral"
    r"|dividend|distribute|masternode|deposit.*payable|withdraw.*payable"
    r"|AMM|DEX|flashLoan|flashSwap)\b",
    re.I,
)
# DAO: gobernanza
_P_DAO_STRONG = re.compile(
    r"\b(governance|proposal|vote|quorum|timelock|Governor"
    r"|castVote|execute.*proposal|queue.*proposal)\b",
    re.I,
)
# NFT: ERC721 implementado (no solo referenciado)
_P_NFT_STRONG = re.compile(
    r"\b(tokenURI|safeMint|ERC721\s*\{|is\s+ERC721"
    r"|setApprovalForAll|ownerOf\s*\(|_tokenId)\b",
    re.I,
)


def _detect_contract_type(source: str) -> str:
    # Eliminar bloques de interfaz/import para no contar sus firmas
    # (las interfaces solo declaran funciones, no las implementan)
    source_no_iface = re.sub(
        r"interface\s+\w+\s*\{[^}]*\}", " ", source, flags=re.S | re.I
    )

    scores = {
        "Token": len(_P_TOKEN_STRONG.findall(source_no_iface)),
        "DeFi": len(_P_DEFI_STRONG.findall(source_no_iface)),
        "DAO": len(_P_DAO_STRONG.findall(source_no_iface)),
        "NFT": len(_P_NFT_STRONG.findall(source_no_iface)),
    }

    # Si hay empate o poca señal, combinamos tipos
    best_score = max(scores.values())
    if best_score == 0:
        return "General"

    winners = [k for k, v in scores.items() if v == best_score]
    if len(winners) == 1:
        return winners[0]

    # Empate: devolver combinación (ej: "Token / DeFi")
    return " / ".join(sorted(winners))


def _parse(slither_json: dict, source: str) -> ContractAnalysis:
    """
    Parser principal

    """
    a = ContractAnalysis()
    a.details["slither_success"] = slither_json.get("success", False)
    a.contract_type = _detect_contract_type(source)

    detectors = slither_json.get("results", {}).get("detectors", [])

    # 1. Procesar hallazgos de Slither
    for d in detectors:
        check = d.get("check", "")
        impact = d.get("impact", "informational").lower()
        desc = d.get("description", "").split("\n")[0][:150].strip()

        # Mapear severidad de Slither a nuestras categorías
        sev_map = {
            "high": "high",
            "medium": "medium",
            "low": "low",
            "informational": "info",
            "optimization": "info",
        }
        sev = sev_map.get(impact, "info")

        if check in _DETECTOR_MAP:
            field_name, human_desc, sev_override = _DETECTOR_MAP[check]
            if sev_override:
                sev = sev_override
            if field_name and hasattr(a, field_name):
                setattr(a, field_name, True)
            msg = human_desc
        else:
            # Detector no mapeado: usar descripción cruda solo si es high/medium
            if impact not in ("high", "medium"):
                continue
            msg = desc

        if msg and msg not in a.findings[sev]:
            a.findings[sev].append(msg)
            if sev in ("critical", "high", "medium") and msg not in a.risks:
                a.risks.append(msg)

    # 2. Análisis de código fuente
    src_checks = [
        (_P_MINT, "can_mint", None),
        (_P_BURN, "can_burn", None),
        (_P_PAUSE, "can_pause", None),
        (_P_BLACKLIST, "has_blacklist", None),
        (_P_UPGRADE, "is_upgradeable", None),
        (_P_FLASH, "has_flash_loan_risk", "Contrato interactúa con flash loans"),
        (_P_ORACLE, "has_oracle_manipulation", None),
        (_P_SELFD, "has_selfdestruct", "Contiene selfdestruct"),
        (_P_DELEGATEC, "has_dangerous_delegatecall", None),
    ]
    for pattern, attr, extra_msg in src_checks:
        if pattern.search(source):
            setattr(a, attr, True)
            if extra_msg and extra_msg not in a.risks:
                a.risks.append(extra_msg)

    if _P_OWNER.search(source):
        a.owner_critical_perms = True
    if _P_RENOUNCE.search(source):
        a.ownership_renounced = True

    #  3. Score de riesgo
    score = 0
    score += len(a.findings["critical"]) * 8
    score += len(a.findings["high"]) * 4
    score += len(a.findings["medium"]) * 2

    # Combinaciones de features peligrosas
    if a.possible_honeypot:
        score += 6
    if a.has_selfdestruct and a.owner_critical_perms:
        score += 5
    if a.has_dangerous_delegatecall and not a.is_upgradeable:
        score += 4
    if a.has_blacklist and a.owner_critical_perms:
        score += 3
    if a.can_pause and a.owner_critical_perms:
        score += 2
    if a.is_upgradeable and not a.ownership_renounced:
        score += 2
    if a.can_mint and a.owner_critical_perms and not a.ownership_renounced:
        score += 2
    if a.has_flash_loan_risk and a.has_oracle_manipulation:
        score += 3

    if score >= 8:
        a.risk_level = "Alto"
        a.recommended = False
    elif score >= 3:
        a.risk_level = "Medio"
        a.recommended = True
    else:
        a.risk_level = "Bajo"
        a.recommended = True

    if a.possible_honeypot or a.findings["critical"]:
        a.recommended = False

    a.details["risk_score"] = score
    a.details["pragma_detected"] = True
    return a


# Función principal
def analyze_contract(sol_path: str) -> ContractAnalysis:
    """
    Analiza un contrato .sol con Slither.
    Funciona para tokens, DeFi, NFTs, DAOs y contratos generales.

    Parámetros:
        sol_path: ruta al archivo .sol descargado

    Retorna:
        ContractAnalysis con resumen para usuarios finales.
    """
    path = Path(sol_path)
    if not path.exists():
        a = ContractAnalysis()
        a.error = f"Archivo no encontrado: {sol_path}"
        return a

    source = path.read_text(encoding="utf-8", errors="ignore")
    version = _detect_pragma(sol_path)
    print(f"[*] Pragma detectado: solidity {version}")

    try:
        _ensure_solc(version)
    except Exception as e:
        a = ContractAnalysis()
        a.error = f"No se pudo configurar solc {version}: {e}"
        return a

    print("[*] Ejecutando Slither...")
    slither_json = _run_slither(sol_path)

    analysis = _parse(slither_json, source)
    analysis.details["pragma_version"] = version
    return analysis
