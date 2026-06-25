"""
api_functions.py
Funciones para interactuar con la API de Etherscan.
"""

import requests
import pandas as pd
import json
import time


class EtherscanAPI:
    """
    Clase para interactuar con la API de Etherscan.
    """

    def __init__(self, api_key: str, api_url: str):
        if not api_key or not api_url:
            raise ValueError("API_KEY y API_URL son requeridos")

        self.api_key = api_key
        self.api_url = api_url

    def _make_request(self, params: dict) -> dict:
        """
        Realiza una solicitud a la API de Etherscan.
        Funcion base para todas las funciones que interactúan con la API.
        Resto de las funciones agregar=n parametros adicionales a este diccionario params.
        """
        base_params = {
            "apikey": self.api_key,
            "chainid": 1,
            "offset": 1000,
        }

        final_params = {**base_params, **params}

        time.sleep(0.5)
        response = requests.get(self.api_url, params=final_params)

        if response.status_code != 200:
            raise Exception(f"Error HTTP: {response.status_code}")

        data = response.json()

        if data.get("status") != "1":
            raise Exception(data.get("result", data.get("message", "Error en la API")))

        return data

    def get_eth_balance(self, address: str) -> float:
        """
        Obtiene el saldo de ETH de una dirección.
        """
        data = self._make_request(
            {
                "module": "account",
                "action": "balance",
                "address": address,
            }
        )

        return int(data.get("result", "0")) / (10**18)

    def get_normal_tx_by_address(self, address: str) -> pd.DataFrame:
        """
        Obtiene la lista de transacciones normales de una dirección.
        """
        data = self._make_request(
            {
                "module": "account",
                "action": "txlist",
                "address": address,
            }
        )

        return pd.DataFrame(data.get("result", []))

    def get_tokens_transfer_by_address(self, address: str) -> pd.DataFrame:
        """
        Obtiene la lista de transferencias de tokens de una dirección.
        """
        data = self._make_request(
            {
                "module": "account",
                "action": "tokentx",
                "address": address,
            }
        )

        return pd.DataFrame(data.get("result", []))

    def get_nfts_by_address(self, address: str) -> pd.DataFrame:
        """
        Obtiene la lista de NFTs de una dirección.
        """
        data = self._make_request(
            {
                "module": "account",
                "action": "tokennfttx",
                "address": address,
            }
        )

        return pd.DataFrame(data.get("result", []))

    def get_beacon_chain_withdrawals_by_address(self, address: str) -> pd.DataFrame:
        """
        Obtiene la lista de retiros de la cadena beacon de una dirección.
        """
        int_param = {
            "apikey": self.api_key,
            "chainid": 1,
            "module": "account",
            "action": "txsBeaconWithdrawal",
            "address": address,
        }
        response = requests.get(self.api_url, params=int_param)
        if response.status_code != 200:
            raise Exception(f"Error HTTP: {response.status_code}")
        data = response.json()
        if data.get("message") == "No transactions found":
            return None
        else:
            return pd.DataFrame(data.get("result"))

    def fetch_contract_source(self, address: str) -> tuple[str | None, str | None]:
        """
        Obtiene el código fuente de un contrato inteligente dado su dirección.
        """
        try:
            data = self._make_request(
                {
                    "module": "contract",
                    "action": "getsourcecode",
                    "address": address,
                }
            )
        except Exception as e:
            return None, str(e)

        source = data["result"][0].get("SourceCode", "")
        if not source:
            return None, "El contrato no está verificado en Etherscan."

        if source.startswith("{{"):
            try:
                inner = json.loads(source[1:-1])
                combined = "\n\n".join(
                    v.get("content", "") for v in inner.get("sources", {}).values()
                )
                return combined or source, None
            except Exception:
                pass

        return source, None

    def detect_address_type(self, address: str) -> dict:
        """
        Funcion de deteccion de tipo de direccion, si es EOA o contrato inteligente.
        LLama a fetch_contract_source para determinar si la direccion es un contrato inteligente o una EOA.
        Si fetch_contract_source devuelve un codigo fuente, entonces es un contrato inteligente, de lo contrario es una EOA.
        """
        _EOA = {
            "type": "eoa",
            "label": "Billetera (EOA)",
            "description": (
                "Esta dirección corresponde a una cuenta de usuario estándar "
                "(Externally Owned Account). Es controlada por una clave privada "
                "y no contiene código ejecutable."
            ),
            "icon": "👤",
        }
        _CONTRACT = {
            "type": "contract",
            "label": "Contrato Inteligente",
            "description": (
                "Esta dirección corresponde a un contrato inteligente desplegado "
                "en la red Ethereum. Posee lógica programable y puede interactuar "
                "automáticamente con otros contratos."
            ),
            "icon": "📄",
        }

        source, err = self.fetch_contract_source(address)

        if source:
            return _CONTRACT
        return _EOA
