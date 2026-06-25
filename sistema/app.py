"""
app.py
Aplicación principal de Streamlit para el análisis de direcciones Ethereum y contratos inteligentes.
Permite a los usuarios ingresar una dirección Ethereum y obtener información detallada sobre su actividad on-chain, incluyendo balances, transacciones,
transferencias de tokens y NFTs, así como un análisis de seguridad para contratos inteligentes.

Importante: Asegúrate de tener un archivo .env con las variables API_KEY y API_URL configuradas para acceder a la API de Etherscan.

Importa api_functions.py para interactuar con la API de Etherscan y complement_functions.py para funciones auxiliares.
Importa contract_analyzer.py para el análisis de contratos inteligentes con Slither.
"""

import pandas as pd
import streamlit as st
import os
from dotenv import load_dotenv
import plotly.graph_objects as go
import networkx as nx
from api_functions import EtherscanAPI
from complement_functions import (
    timer_format,
    get_current_token_balances,
    compute_eth_balance_over_time,
)
from contract_analyzer import analyze_contract
import tempfile

# Titulo app
st.set_page_config(page_title="Análisis de Direcciones Ethereum", layout="wide")

# Cargar variables de entorno
load_dotenv(dotenv_path="C:/Users/juans/Documents/Siglo 21/Sistema/.env")
API_KEY: str = os.getenv("API_KEY")
API_URL: str = os.getenv("API_URL")

# Inicializar la API de Etherscan
api_library = EtherscanAPI(api_key=API_KEY, api_url=API_URL)


def _show_address_type_banner(address_info: dict) -> None:
    """Muestra el banner de tipo de dirección de forma uniforme en ambas páginas."""
    color_map = {
        "contract": "#1f4e79",
        "eoa": "#1a472a",
        "unknown": "#555555",
    }
    # Determinar el color de fondo según el tipo de dirección
    bg = color_map.get(address_info["type"], "#333")
    # Mostrar el banner con la información de la dirección
    st.markdown(
        f"""
        <div style="
            background:{bg};
            border-radius:8px;
            padding:12px 18px;
            margin-bottom:12px;
            display:flex;
            align-items:center;
            gap:12px;
        ">
            <span style="font-size:1.8rem">{address_info['icon']}</span>
            <div>
                <span style="color:#fff;font-weight:700;font-size:1rem">
                    {address_info['label']}
                </span><br>
                <span style="color:#ccc;font-size:0.85rem">
                    {address_info['description']}
                </span>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def page1():
    """
    Página principal para el análisis de direcciones Ethereum.
    """
    st.title("Análisis de Direcciones Ethereum")

    st.text("Direccion de prueba: 0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045")
    # Ingreso de dirección Ethereum
    address = st.text_input(
        "Dirección Ethereum",
        placeholder="0xabc123...",
        max_chars=42,
    )
    # Botón de análisis
    analyze_btn = st.button("Analizar", type="primary", use_container_width=True)

    if not analyze_btn:
        return

    if not address or not address.startswith("0x") or len(address) != 42:
        st.error("Ingresá un address válido (0x... de 42 caracteres).")
        return

    # Detección de tipo de dirección
    with st.spinner("Detectando tipo de dirección..."):
        address_info = api_library.detect_address_type(address)

    _show_address_type_banner(address_info)

    if address_info["type"] == "unknown":
        st.error("No fue posible identificar la dirección. Intentá nuevamente.")
        return

    if address_info["type"] == "contract":
        st.info(
            "💡 Estás analizando un **contrato inteligente**. "
            "Los datos de transacciones y balances corresponden a la actividad on-chain del contrato. "
            "Para un análisis de seguridad completo, usá la pestaña **Análisis de Contrato**.",
            icon="ℹ️",
        )

    # KPIs basicos
    eth_balance = api_library.get_eth_balance(address)
    normal_tx_df = timer_format(api_library.get_normal_tx_by_address(address))
    tokens_transfer_df = api_library.get_tokens_transfer_by_address(address)
    token_balances_df = get_current_token_balances(tokens_transfer_df, address)

    a, b, c, d = st.columns(4)
    a.metric("Balance en ETH", f"{eth_balance:.4f} ETH", border=True)
    b.metric("Balance en USD", f"${eth_balance * 3000:.2f}", border=True)
    c.metric("Número de Transacciones", normal_tx_df.shape[0], border=True)
    d.metric("Número de Tokens", token_balances_df.shape[0], border=True)

    # Gráfico 1: Evolución del saldo ETH
    st.divider()
    st.subheader("📈 Evolución del saldo ETH")

    eth_history_df = compute_eth_balance_over_time(normal_tx_df, address, eth_balance)

    if eth_history_df.empty:
        st.info(
            "No hay suficientes transacciones para graficar la evolución del saldo."
        )
    else:
        # Gráfico de evolución del saldo ETH
        fig_balance = go.Figure()
        fig_balance.add_trace(
            go.Scatter(
                x=eth_history_df["fecha"],
                y=eth_history_df["saldo_eth"],
                mode="lines+markers",
                name="Saldo ETH",
                line=dict(color="#636EFA", width=2),
                marker=dict(size=4),
                hovertemplate="<b>%{x}</b><br>Saldo: %{y:.4f} ETH<extra></extra>",
            )
        )
        fig_balance.update_layout(
            xaxis_title="Fecha",
            yaxis_title="Saldo (ETH)",
            hovermode="x unified",
            height=400,
            margin=dict(l=0, r=0, t=10, b=0),
        )
        st.plotly_chart(fig_balance, use_container_width=True)

    st.divider()

    # Gráfico 2: Grafo de interacciones 
    st.subheader("🕸️ Grafo de interacciones on-chain")

    _MAX_NODES = 20

    if normal_tx_df.empty:
        st.info("No hay transacciones para construir el grafo.")
    else:
        addr_lower = address.lower()

        sent = (
            normal_tx_df[normal_tx_df["from"].str.lower() == addr_lower]
            .groupby("to")
            .size()
            .rename("enviadas")
        )
        received = (
            normal_tx_df[normal_tx_df["to"].str.lower() == addr_lower]
            .groupby("from")
            .size()
            .rename("recibidas")
        )
        interactions = (
            pd.concat([sent, received], axis=1)
            .fillna(0)
            .astype(int)
            .assign(total=lambda d: d["enviadas"] + d["recibidas"])
            .sort_values("total", ascending=False)
            .head(_MAX_NODES)
            .reset_index()
        )
        # Normalizar nombre de columna de contraparte
        interactions.columns = [
            "contraparte" if c in ("to", "from", "index") else c
            for c in interactions.columns
        ]

        # Construcción del grafo de interacciones
        G = nx.DiGraph()
        center = address[:8] + "…"
        G.add_node(center, tipo="centro")

        for _, row in interactions.iterrows():
            cp = str(row["contraparte"])
            label = cp[:8] + "…"
            G.add_node(label, tipo="contraparte")
            if row.get("enviadas", 0) > 0:
                G.add_edge(center, label, weight=int(row["enviadas"]))
            if row.get("recibidas", 0) > 0:
                G.add_edge(label, center, weight=int(row["recibidas"]))

        pos = nx.spring_layout(G, seed=42, k=1.5)

        edge_x, edge_y = [], []
        for u, v in G.edges():
            x0, y0 = pos[u]
            x1, y1 = pos[v]
            edge_x += [x0, x1, None]
            edge_y += [y0, y1, None]

        edge_trace = go.Scatter(
            x=edge_x,
            y=edge_y,
            mode="lines",
            line=dict(width=1, color="#888"),
            hoverinfo="none",
        )

        node_x = [pos[n][0] for n in G.nodes()]
        node_y = [pos[n][1] for n in G.nodes()]
        node_colors = [
            "#EF553B" if G.nodes[n]["tipo"] == "centro" else "#636EFA"
            for n in G.nodes()
        ]
        node_sizes = [20 if G.nodes[n]["tipo"] == "centro" else 10 for n in G.nodes()]
        node_text = list(G.nodes())

        node_trace = go.Scatter(
            x=node_x,
            y=node_y,
            mode="markers+text",
            text=node_text,
            textposition="top center",
            textfont=dict(size=9),
            marker=dict(
                size=node_sizes, color=node_colors, line=dict(width=1, color="white")
            ),
            hovertemplate="<b>%{text}</b><extra></extra>",
        )

        fig_graph = go.Figure(
            data=[edge_trace, node_trace],
            layout=go.Layout(
                height=500,
                margin=dict(l=0, r=0, t=10, b=0),
                xaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
                yaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
                showlegend=False,
                hovermode="closest",
            ),
        )
        st.plotly_chart(fig_graph, use_container_width=True)
        st.caption(
            f"Se muestran las {_MAX_NODES} contrapartes con mayor número de interacciones. "
            "🔴 - dirección analizada · 🔵 - contraparte."
        )

    # Tablas de datos 
    st.divider()
    st.subheader("Tokens actuales")
    if token_balances_df.empty:
        st.info("No se encontraron balances de tokens.")
    else:
        st.dataframe(
            token_balances_df.sort_values("balance", ascending=False),
            use_container_width=True,
        )

    st.subheader("Transferencias de Tokens")
    st.text("")
    st.dataframe(tokens_transfer_df)
    st.divider()

    st.subheader("Transacciones Normales")
    st.dataframe(normal_tx_df)
    st.divider()

    nft_transfer_df = timer_format(api_library.get_nfts_by_address(address))
    st.subheader("Transferencias de NFTs")
    st.dataframe(nft_transfer_df)
    st.divider()

    st.subheader("Retiros en la Beacon Chain")
    stakers_df = api_library.get_beacon_chain_withdrawals_by_address(address)
    if stakers_df is None:
        st.info(
            "No se encontraron datos de retiros en la Beacon Chain para esta dirección."
        )
    else:
        st.dataframe(stakers_df)


def page2():
    st.title("🔬 Análisis de Smart Contracts")
    st.caption("Ingresá un address de Ethereum para analizar el contrato con Slither.")

    address = st.text_input(
        "Address del contrato",
        placeholder="0xabc123...",
        max_chars=42,
    )
    st.text("Direccion de prueba: 0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045")
    analyze_btn = st.button(
        "Analizar contrato", type="primary", use_container_width=True
    )

    if not analyze_btn:
        return

    if not address or not address.startswith("0x") or len(address) != 42:
        st.error("Ingresá un address válido (0x... de 42 caracteres).")
        return

    # Detección de tipo de dirección ──
    with st.spinner("Detectando tipo de dirección..."):
        address_info = api_library.detect_address_type(address)

    _show_address_type_banner(address_info)

    if address_info["type"] != "contract":
        st.warning(
            "⚠️ La dirección ingresada no corresponde a un contrato activo. "
            "El análisis con Slither requiere un contrato inteligente desplegado.",
            icon="⚠️",
        )
        return

    # Paso 1: descargar código ──
    with st.status("📥 Descargando código fuente desde Etherscan..."):
        source, err = api_library.fetch_contract_source(address)

        if err:
            st.error(err)
            return
        st.write(f"✅ Código descargado ({len(source):,} caracteres)")

    # Paso 2: guardar en archivo temporal ──
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".sol", delete=False, encoding="utf-8"
    ) as tmp:
        tmp.write(source)
        tmp_path = tmp.name

    # Paso 3: analizar con Slither ──
    with st.status("🔬 Analizando con Slither (puede tardar unos segundos)..."):
        analysis = analyze_contract(tmp_path)

    try:
        os.unlink(tmp_path)
    except Exception:
        pass

    if analysis.error:
        st.error(f"Error durante el análisis: {analysis.error}")
        return

    # Resultado ──
    risk_color = {"Bajo": "green", "Medio": "orange", "Alto": "red"}.get(
        analysis.risk_level, "gray"
    )
    st.markdown(
        f"<h2 style='color:{risk_color}'>Nivel de riesgo: {analysis.risk_level} "
        f"· Tipo: {analysis.contract_type}</h2>",
        unsafe_allow_html=True,
    )

    if analysis.recommended:
        st.success("✅ El contrato parece razonablemente seguro para interactuar.")
    else:
        st.error("🚫 No se recomienda interactuar con este contrato.")

    st.divider()

    col1, col2, col3 = st.columns(3)
    col1.metric("Puede mintear", "Sí" if analysis.can_mint else "No")
    col2.metric("Puede pausar", "Sí" if analysis.can_pause else "No")
    col3.metric("Posible honeypot", "Sí" if analysis.possible_honeypot else "No")

    col4, col5, col6 = st.columns(3)
    col4.metric("Owner crítico", "Sí" if analysis.owner_critical_perms else "No")
    col5.metric("Blacklist", "Sí" if analysis.has_blacklist else "No")
    col6.metric("Upgradeable", "Sí" if analysis.is_upgradeable else "No")

    st.divider()

    st.subheader("⚠️ Riesgos detectados")

    critical = analysis.findings.get("critical", [])
    high = analysis.findings.get("high", [])
    medium = analysis.findings.get("medium", [])
    low = analysis.findings.get("low", [])

    if not (critical or high or medium or low):
        st.info("No se detectaron riesgos significativos.")
    else:
        for item in critical:
            st.error(f"🚨 **Crítico** — {item}")
        for item in high:
            st.error(f"🔴 **Alto** — {item}")
        for item in medium:
            st.warning(f"🟡 **Medio** — {item}")
        for item in low:
            st.info(f"🔵 **Bajo** — {item}")

    with st.expander("🔧 Detalles técnicos"):
        st.json(analysis.details)

    with st.expander("📄 Ver código fuente"):
        st.code(source, language="solidity")


# ──────────────────────────────────────────
# Navegación
# ──────────────────────────────────────────

pg = st.navigation(
    [
        st.Page(page1, title="Analisis de Datos", icon=":material/search:"),
        st.Page(page2, title="Análisis de Contrato", icon=":material/code:"),
    ]
)
pg.run()
