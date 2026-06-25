"""
complement_functions.py
Funciones complementarias para el análisis de datos de la API de Etherscan.
Estas funciones ayudan a procesar y analizar los datos obtenidos de la API.
"""

import pandas as pd
import datetime


def timer_format(df: pd.DataFrame) -> pd.DataFrame:
    """
    Convierte la columna 'timeStamp' de un DataFrame a formato datetime y agrega columnas de fecha y hora.
    """
    df["timeStamp"] = df["timeStamp"].astype(int)
    df["datetime"] = df["timeStamp"].apply(lambda x: datetime.datetime.fromtimestamp(x))

    df["datetime"] = pd.to_datetime(df["timeStamp"].astype(int), unit="s")

    # Nueva columna solo fecha
    df["fecha"] = df["datetime"].dt.date

    # Nueva columna solo hora
    df["hora"] = df["datetime"].dt.time
    df.drop(columns=["timeStamp", "datetime"], inplace=True)
    return df


def get_current_token_balances(df: pd.DataFrame, address: str) -> pd.DataFrame:
    """
    Reconstruye los balances actuales de tokens ERC20
    usando el historial de transferencias (tokentx).
    """

    if df.empty:
        return pd.DataFrame()

    address = address.lower()
    balances = {}

    for _, row in df.iterrows():
        contract = row["contractAddress"]

        if contract not in balances:
            # Inicializa en cero el balance del token si no existe
            balances[contract] = {
                "token_name": row["tokenName"],
                "token_symbol": row["tokenSymbol"],
                "decimals": int(row["tokenDecimal"]),
                "balance": 0,
            }

        value = int(row["value"])
        # Actualiza el balance según la dirección de envío y recepción
        if row["to"].lower() == address:
            balances[contract]["balance"] += value

        if row["from"].lower() == address:
            balances[contract]["balance"] -= value

    result = []

    for contract, data in balances.items():
        human_balance = data["balance"] / (10 ** data["decimals"])

        if human_balance > 0:
            result.append(
                {
                    "contract_address": contract,
                    "token_name": data["token_name"],
                    "token_symbol": data["token_symbol"],
                    "balance": human_balance,
                }
            )

    result_df = pd.DataFrame(result)

    if not result_df.empty:
        result_df = result_df.sort_values(by="balance", ascending=False)

    return result_df.reset_index(drop=True)


def compute_eth_balance_over_time(
    normal_tx_df: pd.DataFrame, address: str, current_balance: float
) -> pd.DataFrame:
    """
    Reconstruye la evolución del saldo ETH a lo largo del tiempo
    usando el historial de transacciones normales.
    """
    if normal_tx_df.empty:
        return pd.DataFrame(columns=["fecha", "saldo_eth"])

    address = address.lower()
    df = normal_tx_df.copy()

    df["datetime"] = pd.to_datetime(
        df["fecha"].astype(str) + " " + df["hora"].astype(str)
    )
    df = df.sort_values("datetime")

    df["value_eth"] = df["value"].astype(float) / 1e18
    df["gas_eth"] = df["gasUsed"].astype(float) * df["gasPrice"].astype(float) / 1e18
    df["is_error"] = df["isError"].astype(str) == "1"

    def delta(row):
        # Calcula el cambio en el saldo ETH para cada transacción
        if row["is_error"]:
            return -row["gas_eth"] if row["from"].lower() == address else 0.0
        d = 0.0
        if row["to"].lower() == address:
            d += row["value_eth"]
        if row["from"].lower() == address:
            d -= row["value_eth"] + row["gas_eth"]
        return d

    df["delta"] = df.apply(delta, axis=1)

    total_delta = df["delta"].sum()
    initial_balance = current_balance - total_delta
    df["saldo_eth"] = initial_balance + df["delta"].cumsum()

    first_date = df["datetime"].iloc[0] - pd.Timedelta(days=1)
    initial_row = pd.DataFrame([{"datetime": first_date, "saldo_eth": initial_balance}])
    result = pd.concat([initial_row, df[["datetime", "saldo_eth"]]], ignore_index=True)

    result["fecha"] = result["datetime"].dt.date
    result = result.groupby("fecha")["saldo_eth"].last().reset_index()

    return result
