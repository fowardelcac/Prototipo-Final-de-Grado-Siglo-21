
# Sistema de Analisis y Visualizacion de Datos On-chain para la Evaluación de Direcciones Ethereum y Seguridad de Smart Contracts

Herramienta web para el análisis de direcciones Ethereum y contratos inteligentes. Permite explorar la actividad on-chain de cualquier dirección (EOA o contrato), visualizar transacciones, balances de tokens y NFTs, y ejecutar un análisis de seguridad sobre el código fuente de contratos con **Slither**.

---

## 📋 Características

- **Detección de tipo de dirección**: distingue automáticamente entre billeteras (EOA) y contratos inteligentes.
- **KPIs on-chain**: balance en ETH, cantidad de transacciones, tokens activos.
- **Evolución del saldo ETH**: gráfico histórico reconstruido desde el historial de transacciones.
- **Grafo de interacciones**: visualización de las contrapartes con mayor actividad.
- **Balances de tokens ERC20**: reconstrucción del saldo actual a partir de transferencias históricas.
- **Tablas de datos**: transacciones normales, transferencias de tokens, NFTs y retiros de Beacon Chain.
- **Análisis de seguridad de contratos**: análisis estático con Slither, clasificación de riesgo y detección de vulnerabilidades.

---

## 🗂️ Estructura del proyecto

```
.
├── app.py                  # Aplicación principal de Streamlit (UI y navegación)
├── api_functions.py        # Cliente para la API de Etherscan
├── complement_functions.py # Funciones de procesamiento y análisis de datos
├── contract_analyzer.py    # Análisis estático de contratos con Slither
└── .env                    # Variables de entorno

### Descripción de módulos

| Archivo | Responsabilidad |
|---|---|
| `app.py` | Interfaz Streamlit, navegación entre páginas, visualizaciones con Plotly |
| `api_functions.py` | Clase `EtherscanAPI`: balance ETH, transacciones, tokens, NFTs, código fuente |
| `complement_functions.py` | Formato de timestamps, reconstrucción de balances ERC20, evolución del saldo ETH |
| `contract_analyzer.py` | Clase `ContractAnalysis`, integración con Slither, scoring de riesgo |

---

## ⚙️ Instalación

### Requisitos previos

- Python 3.10+
- [Slither](https://github.com/crytic/slither) instalado y disponible en el PATH
- [solc-select](https://github.com/crytic/solc-select) para gestión de versiones del compilador Solidity

```



### 1. Clonar el repositorio

```bash
git clone https://github.com/fowardelcac/Prototipo-Final-de-Grado-Siglo-21.git
cd <nombre-del-repositorio>
```

### 2. Instalar dependencias Python

```bash
pip install -r requirements.txt

```

### 3. Configurar variables de entorno

Crear un archivo `.env` en la raíz del proyecto:

```env
API_KEY=tu_api_key_de_etherscan
API_URL=https://api.etherscan.io/api
```

> Obtené tu API key gratuita en [etherscan.io/apis](https://etherscan.io/apis).

---

## 🚀 Uso

```bash
streamlit run app.py
```

La aplicación abre en `http://localhost:8501` con dos páginas:

### Página 1 — Análisis de Datos

1. Ingresá una dirección Ethereum (42 caracteres, comenzando con `0x`).
2. Hacé clic en **Analizar**.
3. La app detecta si es una EOA o un contrato y muestra:
   - Balance ETH y estimación en USD
   - Gráfico de evolución del saldo
   - Grafo de interacciones on-chain
   - Balances de tokens ERC20 actuales
   - Tablas de transacciones, transferencias y NFTs

**Dirección de prueba:** `0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045`

### Página 2 — Análisis de Contrato

1. Ingresá la dirección de un contrato inteligente verificado en Etherscan.
2. Hacé clic en **Analizar contrato**.
3. La app descarga el código fuente, lo analiza con Slither y muestra:
   - Nivel de riesgo (Bajo / Medio / Alto)
   - Tipo de contrato (Token, DeFi, NFT, DAO, General)
   - Vulnerabilidades detectadas por severidad (Crítico, Alto, Medio, Bajo)
   - Flags de características: mint, burn, pause, blacklist, upgradeable, honeypot
   - Código fuente completo

---

## 🔬 Sistema de análisis de contratos

El módulo `contract_analyzer.py` combina dos fuentes de información:

### Análisis estático con Slither

Detecta más de 40 tipos de vulnerabilidades, entre ellas:

| Categoría | Ejemplos |
|---|---|
| Reentrancia | `reentrancy-eth`, `reentrancy-no-eth` |
| Control de acceso | `arbitrary-send-eth`, `tx-origin`, `unprotected-upgrade` |
| Aritmética | `overflow`, `tautology` |
| Llamadas externas | `unchecked-lowlevel`, `unchecked-send` |
| DoS | `loops`, `msg-value-loop` |
| Flash loans / oracle | Detectados también por análisis de código fuente |

### Análisis de código fuente (regex)

Detecta patrones directamente en el código Solidity:

- Funciones de mint, burn, pause y blacklist
- Uso de `selfdestruct` y `delegatecall`
- Integración con flash loans y oráculos de precios
- Contratos upgradeables (UUPS, Transparent Proxy)
- Permisos de owner y si el ownership fue renunciado

### Score de riesgo

El nivel de riesgo final se calcula con un sistema de puntos:

```
Crítico × 8 + Alto × 4 + Medio × 2 + combinaciones peligrosas
```

| Puntaje | Nivel | Recomendación |
|---|---|---|
| < 3 | 🟢 Bajo | Uso recomendado |
| 3 – 7 | 🟡 Medio | Precaución |
| ≥ 8 | 🔴 Alto | No recomendado |

---

## 📦 Módulos y clases principales

### `EtherscanAPI` (`api_functions.py`)

```python
api = EtherscanAPI(api_key="...", api_url="...")

api.get_eth_balance(address)                    # → float (ETH)
api.get_normal_tx_by_address(address)           # → pd.DataFrame
api.get_tokens_transfer_by_address(address)     # → pd.DataFrame
api.get_nfts_by_address(address)                # → pd.DataFrame
api.get_beacon_chain_withdrawals_by_address(address)  # → pd.DataFrame | None
api.fetch_contract_source(address)              # → tuple[str | None, str | None]
api.detect_address_type(address)                # → dict {type, label, description, icon}
```

### `ContractAnalysis` (`contract_analyzer.py`)

```python
from contract_analyzer import analyze_contract

analysis = analyze_contract("/ruta/al/contrato.sol")

analysis.risk_level       # "Bajo" | "Medio" | "Alto"
analysis.contract_type    # "Token" | "DeFi" | "NFT" | "DAO" | "General"
analysis.recommended      # bool
analysis.findings         # dict con listas por severidad
analysis.can_mint         # bool
analysis.is_upgradeable   # bool
# ... y más atributos
```

### Funciones utilitarias (`complement_functions.py`)

```python
timer_format(df)                                    # Convierte timestamps a fecha/hora
get_current_token_balances(df, address)             # Reconstruye balances ERC20 actuales
compute_eth_balance_over_time(df, address, balance) # Evolución histórica del saldo ETH
```

---

## ⚠️ Consideraciones

- La API de Etherscan gratuita tiene un límite de **5 requests/segundo**. La clase `EtherscanAPI` incluye un delay de 0.5s entre llamadas.
- El análisis con Slither requiere que `solc` (compilador de Solidity) esté disponible. El módulo instala automáticamente la versión correspondiente al pragma del contrato usando `solc-select`.
- Solo se pueden analizar contratos **verificados** en Etherscan (con código fuente publicado).
- La estimación del balance en USD usa un precio fijo de $3000/ETH. Para producción, reemplazarlo con una fuente de precios en tiempo real.

---
