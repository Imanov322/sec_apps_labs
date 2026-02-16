import requests

BASE = "http://localhost:3000"

ENDPOINTS = [
    {"method": "GET",  "path": "/rest/products/search", "param": "q"},
    {"method": "GET",  "path": "/api/Products",         "param": None},
    {"method": "POST", "path": "/rest/user/login",      "param": "email"},
    {"method": "GET",  "path": "/api/Challenges",       "param": None},
    {"method": "GET",  "path": "/api/Feedbacks",        "param": None},
]

PAYLOADS = [
    "emil",
    "",
    "12345",
    1,
    0,
    "test@example.com",
    "admin",
    "<script>alert(1)</script>",
    "' OR '1'='1",
]

def log(method, path, payload, status, length):
    print(
        f"Endpoint: {path} | Method: {method} | "
        f"Payload: {payload} | Status: {status} | Response Length: {length}"
    )


def main():
    session = requests.Session()

    for ep in ENDPOINTS:
        method = ep["method"]
        url = BASE + ep["path"]
        param = ep["param"]

        test_payloads = PAYLOADS if param else [None]

        for payload in test_payloads:
            try:
                if method == "GET":
                    params = {param: payload} if param else None
                    resp = session.get(url, params=params, timeout=10)
                else:
                    body = {param: payload} if param else None
                    resp = session.post(url, json=body, timeout=10)

                log(method, ep["path"], payload, resp.status_code, len(resp.text))
            except requests.RequestException as e:
                log(method, ep["path"], payload, f"ERROR: {e}", 0)


if __name__ == "__main__":
    main()
