from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
import uuid
from dataclasses import dataclass
from typing import Any, Dict, Optional, Protocol

logger = logging.getLogger("maxguard.yookassa")

_PAYMENT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{4,64}$")

YOOKASSA_IP_NETWORKS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "185.71.76.0/27",
        "185.71.77.0/27",
        "77.75.153.0/25",
        "77.75.156.11/32",
        "77.75.156.35/32",
        "77.75.154.128/25",
        "2a02:5180::/32",
    )
)


def is_valid_payment_id(payment_id: str) -> bool:
    return bool(payment_id and _PAYMENT_ID_RE.match(payment_id))


def is_yookassa_ip(ip_str: str) -> bool:
    """Validates a single IP address against official YooKassa webhook subnets."""
    if not ip_str or "," in ip_str:
        return False
    candidate = ip_str.strip()
    if candidate.startswith("::ffff:"):
        candidate = candidate[7:]
    try:
        addr = ipaddress.ip_address(candidate)
    except ValueError:
        return False
    return any(addr in net for net in YOOKASSA_IP_NETWORKS)


@dataclass
class CreatedYooKassaPayment:
    payment_id: str
    status: str
    confirmation_url: str
    amount_value: str


@dataclass
class VerifiedYooKassaPayment:
    payment_id: str
    status: str
    paid: bool
    amount_value: str
    currency: str
    metadata: Dict[str, Any]


class YooKassaClientProtocol(Protocol):
    async def create_payment(
        self,
        amount_rub: int,
        description: str,
        return_url: str,
        metadata: Dict[str, Any],
        customer_email: Optional[str] = None,
    ) -> CreatedYooKassaPayment: ...

    async def get_payment(self, payment_id: str) -> VerifiedYooKassaPayment: ...

    async def close(self) -> None: ...


class YooKassaError(RuntimeError):
    pass


class YooKassaClient:
    BASE_URL = "https://api.yookassa.ru/v3"

    def __init__(
        self,
        shop_id: str,
        secret_key: str,
        send_receipt: bool = False,
        vat_code: int = 1,
        tax_system_code: Optional[int] = None,
        timeout: float = 15.0,
    ) -> None:
        import httpx

        self.shop_id = shop_id
        self.secret_key = secret_key
        self.send_receipt = send_receipt
        self.vat_code = vat_code
        self.tax_system_code = tax_system_code
        client_timeout = httpx.Timeout(
            connect=min(5.0, float(timeout)),
            read=float(timeout),
            write=10.0,
            pool=5.0,
        )
        transport = None
        try:
            # Force IPv4: Docker containers on VPS/Bothost often have broken IPv6 egress to api.yookassa.ru
            transport = httpx.AsyncHTTPTransport(local_address="0.0.0.0")
        except Exception as exc:
            logger.warning("Could not bind IPv4 local_address for YooKassa client: %s", exc)
            transport = None
        self._client = httpx.AsyncClient(
            base_url=self.BASE_URL,
            auth=(shop_id, secret_key),
            timeout=client_timeout,
            headers={"Content-Type": "application/json"},
            transport=transport,
        )

    async def _request_with_retry(
        self,
        method: str,
        path: str,
        *,
        json_body: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
        max_attempts: int = 2,
    ) -> Any:
        import httpx

        last_exc: Optional[Exception] = None
        for attempt in range(1, max(1, max_attempts) + 1):
            try:
                if method == "POST":
                    return await self._client.post(path, json=json_body, headers=headers)
                return await self._client.get(path, headers=headers)
            except (httpx.ConnectTimeout, httpx.ConnectError, httpx.ReadTimeout, httpx.RemoteProtocolError) as exc:
                last_exc = exc
                logger.warning(
                    "YooKassa %s %s network error (attempt %d/%d): %s: %s",
                    method,
                    path,
                    attempt,
                    max_attempts,
                    type(exc).__name__,
                    exc,
                )
                if attempt < max_attempts:
                    await asyncio.sleep(0.6)
                    continue
            except httpx.HTTPError as exc:
                logger.error("YooKassa %s %s HTTP error: %s: %s", method, path, type(exc).__name__, exc)
                raise YooKassaError("Сетевая ошибка при обращении к ЮKassa. Попробуйте чуть позже.") from exc

        raise YooKassaError(
            f"Не удалось подключиться к серверу ЮKassa ({type(last_exc).__name__ if last_exc else 'timeout'}). "
            "Попробуйте ещё раз через 10–20 секунд."
        )

    async def close(self) -> None:
        await self._client.aclose()

    async def create_payment(
        self,
        amount_rub: int,
        description: str,
        return_url: str,
        metadata: Dict[str, Any],
        customer_email: Optional[str] = None,
    ) -> CreatedYooKassaPayment:
        value_str = f"{amount_rub:.2f}"
        payload: Dict[str, Any] = {
            "amount": {"value": value_str, "currency": "RUB"},
            "capture": True,
            "confirmation": {
                "type": "redirect",
                "return_url": return_url,
            },
            "description": description[:128],
            "metadata": {k: str(v) for k, v in metadata.items()},
        }

        if self.send_receipt:
            if not customer_email:
                raise YooKassaError("Для формирования чека 54-ФЗ требуется e-mail покупателя.")
            receipt: Dict[str, Any] = {
                "customer": {"email": customer_email.strip()},
                "items": [
                    {
                        "description": description[:128],
                        "quantity": "1.00",
                        "amount": {"value": value_str, "currency": "RUB"},
                        "vat_code": self.vat_code,
                        "payment_mode": "full_prepayment",
                        "payment_subject": "service",
                    }
                ],
            }
            if self.tax_system_code is not None:
                receipt["tax_system_code"] = self.tax_system_code
            payload["receipt"] = receipt

        idem_key = str(uuid.uuid4())
        resp = await self._request_with_retry(
            "POST",
            "/payments",
            json_body=payload,
            headers={"Idempotence-Key": idem_key},
        )
        if resp.status_code >= 400:
            logger.error("YooKassa create_payment failed: status=%s body=%s", resp.status_code, resp.text[:300])
            raise YooKassaError(f"Ошибка ЮKassa ({resp.status_code}): не удалось создать платёж.")

        data = resp.json()
        conf = data.get("confirmation") or {}
        url = conf.get("confirmation_url", "")
        if not url:
            raise YooKassaError("ЮKassa не вернула ссылку на оплату.")

        return CreatedYooKassaPayment(
            payment_id=str(data["id"]),
            status=str(data.get("status", "pending")),
            confirmation_url=str(url),
            amount_value=str((data.get("amount") or {}).get("value", value_str)),
        )

    async def get_payment(self, payment_id: str) -> VerifiedYooKassaPayment:
        if not is_valid_payment_id(payment_id):
            raise YooKassaError("Некорректный идентификатор платежа ЮKassa.")
        resp = await self._request_with_retry("GET", f"/payments/{payment_id}")
        if resp.status_code >= 400:
            logger.error("YooKassa get_payment failed: status=%s id=%s", resp.status_code, payment_id)
            raise YooKassaError(f"Ошибка проверки платежа ЮKassa ({resp.status_code}).")
        data = resp.json()
        amt = data.get("amount") or {}
        return VerifiedYooKassaPayment(
            payment_id=str(data["id"]),
            status=str(data.get("status", "")),
            paid=bool(data.get("paid", False)),
            amount_value=str(amt.get("value", "0.00")),
            currency=str(amt.get("currency", "RUB")),
            metadata=dict(data.get("metadata") or {}),
        )
