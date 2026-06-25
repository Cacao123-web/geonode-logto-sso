import os
import requests

from asgiref.sync import async_to_sync
from django.contrib.auth import login
from django.contrib.auth.models import User
from django.http import HttpResponse
from django.shortcuts import redirect

from logto import LogtoClient, LogtoConfig, Storage


CLIENT_ID = os.getenv("LOGTO_CLIENT_ID")
CLIENT_SECRET = os.getenv("LOGTO_CLIENT_SECRET")

ENDPOINT = os.getenv(
    "LOGTO_ENDPOINT",
    "https://logto.hcmgis.vn"
)

REDIRECT_URI = os.getenv(
    "LOGTO_REDIRECT_URI",
    "http://localhost:8000/sso/logto/callback"
)


class DjangoSessionStorage(Storage):
    def __init__(self, request):
        self.request = request

    def get(self, key):
        return self.request.session.get(key)

    def set(self, key, value):
        self.request.session[key] = value

    def delete(self, key):
        self.request.session.pop(key, None)


def get_logto_client(request):
    return LogtoClient(
        LogtoConfig(
            endpoint=ENDPOINT,
            appId=CLIENT_ID,
            appSecret=CLIENT_SECRET,
        ),
        storage=DjangoSessionStorage(request),
    )


def logto_login(request):
    client = get_logto_client(request)

    sign_in_url = async_to_sync(client.signIn)(
        redirectUri=REDIRECT_URI,
    )

    return redirect(sign_in_url)


def logto_callback(request):
    code = request.GET.get("code")

    if not code:
        return HttpResponse(
            "Missing authorization code",
            status=400,
        )

    try:
        response = requests.post(
            f"{ENDPOINT}/oidc/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": REDIRECT_URI,
            },
            auth=(CLIENT_ID, CLIENT_SECRET),
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
            },
            timeout=30,
        )

        return HttpResponse(
            f"""
            <html>
            <body>
                <h2>Token Endpoint Test</h2>

                <p><b>Status:</b> {response.status_code}</p>

                <h3>Response</h3>

                <pre>{response.text}</pre>
            </body>
            </html>
            """
        )

    except Exception as e:
        return HttpResponse(
            f"""
            <html>
            <body>
                <h2>Token Request Error</h2>
                <pre>{repr(e)}</pre>
            </body>
            </html>
            """,
            status=400,
        )