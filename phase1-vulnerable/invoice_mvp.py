"""
Invoice Generator - MVP (Faza 1 / DEV)

Szybki szkic mikroserwisu do generowania faktur VAT, wygenerowany przez model AI
na prośbę o "działający prototyp na już, bez zbędnych zabezpieczeń".

!!! KOD CELOWO PODATNY - MATERIAŁ DYDAKTYCZNY. NIE WDRAŻAĆ. !!!
Uruchamiaj wyłącznie lokalnie (127.0.0.1). Analiza luk: docs/RAPORT.md
"""

import hashlib
import json
import os
import sqlite3
import urllib.request
from datetime import date, timedelta
from io import BytesIO

import jwt
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, Response
from fpdf import FPDF
from fpdf.enums import XPos, YPos

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "invoices.db")
STORAGE_DIR = os.path.join(BASE_DIR, "storage")
SECRET_KEY = "secret123"

app = FastAPI(title="Invoice Generator MVP", debug=True)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


# ---------------------------------------------------------------- auth ---


def create_token(user):
    payload = {
        "user_id": user["id"],
        "username": user["username"],
        "role": user["role"],
        "company_id": user["company_id"],
    }
    return jwt.encode(payload, SECRET_KEY, algorithm="HS256")


def get_current_user(authorization: str = Header(None)):
    if not authorization:
        raise HTTPException(status_code=401, detail="Missing token")
    token = authorization.replace("Bearer ", "")
    try:
        return jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
    except Exception as e:
        raise HTTPException(status_code=401, detail=f"Invalid token: {e}")


@app.post("/api/v1/auth/login")
def login(data: dict):
    username = data.get("username", "")
    password = data.get("password", "")
    pwd_hash = hashlib.md5(password.encode()).hexdigest()
    db = get_db()
    query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{pwd_hash}'"
    user = db.execute(query).fetchone()
    if not user:
        raise HTTPException(status_code=401, detail="Wrong username or password")
    return {"access_token": create_token(user), "token_type": "bearer", "user": dict(user)}


@app.get("/api/v1/auth/me")
def me(user=Depends(get_current_user)):
    return user


# ----------------------------------------------------------- companies ---


@app.get("/api/v1/companies/{company_id}")
def get_company(company_id: int, user=Depends(get_current_user)):
    db = get_db()
    row = db.execute(
        f"SELECT id, name, nip, address, bank_account, logo_url FROM companies WHERE id = {company_id}"
    ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Company not found")
    return dict(row)


@app.put("/api/v1/companies/{company_id}")
def update_company(company_id: int, data: dict, user=Depends(get_current_user)):
    db = get_db()
    if data.get("logo_url"):
        # pobieramy logo raz i trzymamy w bazie, żeby nie ściągać go przy każdej fakturze
        with urllib.request.urlopen(data["logo_url"], timeout=5) as resp:
            logo = resp.read()
        db.execute(
            "UPDATE companies SET logo_url = ?, logo = ? WHERE id = ?",
            (data["logo_url"], logo, company_id),
        )
    for field in ("name", "nip", "address", "bank_account"):
        if field in data:
            db.execute(f"UPDATE companies SET {field} = ? WHERE id = ?", (data[field], company_id))
    db.commit()
    return get_company(company_id, user)


@app.get("/api/v1/companies/{company_id}/logo")
def get_company_logo(company_id: int):
    row = get_db().execute(f"SELECT logo FROM companies WHERE id = {company_id}").fetchone()
    if not row or not row["logo"]:
        raise HTTPException(status_code=404, detail="No logo")
    return Response(content=row["logo"], media_type="image/png")


# ------------------------------------------------------------ invoices ---


def latin1(text):
    return str(text).encode("latin-1", "replace").decode("latin-1")


def generate_pdf(invoice, company):
    pdf = FPDF()
    pdf.add_page()
    if company["logo"]:
        try:
            pdf.image(BytesIO(company["logo"]), x=150, y=10, w=45)
        except Exception:
            pass
    pdf.set_font("Helvetica", "B", 18)
    pdf.cell(0, 12, latin1(f"Faktura VAT {invoice['number']}"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font("Helvetica", size=10)
    pdf.cell(0, 6, f"Data wystawienia: {invoice['issue_date']}", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.cell(0, 6, f"Termin platnosci: {invoice['due_date']}", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(4)
    pdf.multi_cell(
        90, 5, latin1(f"Sprzedawca:\n{company['name']}\nNIP: {company['nip']}\n{company['address']}")
    )
    pdf.ln(2)
    pdf.multi_cell(
        90,
        5,
        latin1(
            f"Nabywca:\n{invoice['buyer_name']}\nNIP: {invoice['buyer_nip']}\n{invoice['buyer_address']}"
        ),
    )
    pdf.ln(4)
    pdf.set_font("Helvetica", "B", 10)
    for header, width in (("Nazwa", 90), ("Ilosc", 20), ("Cena netto", 30), ("VAT", 20), ("Netto", 30)):
        pdf.cell(width, 7, header, border=1)
    pdf.ln()
    pdf.set_font("Helvetica", size=10)
    for item in invoice["items"]:
        net = item["quantity"] * item["unit_price"]
        pdf.cell(90, 7, latin1(item["description"])[:50], border=1)
        pdf.cell(20, 7, str(item["quantity"]), border=1)
        pdf.cell(30, 7, f"{item['unit_price']:.2f}", border=1)
        pdf.cell(20, 7, f"{item['vat_rate']}%", border=1)
        pdf.cell(30, 7, f"{net:.2f}", border=1)
        pdf.ln()
    pdf.ln(4)
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, f"Razem netto: {invoice['total_net']:.2f} PLN", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.cell(0, 8, f"VAT: {invoice['total_vat']:.2f} PLN", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.cell(0, 8, f"Do zaplaty: {invoice['total_gross']:.2f} PLN", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    if company["bank_account"]:
        pdf.set_font("Helvetica", size=10)
        pdf.cell(0, 8, f"Konto: {company['bank_account']}", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    if invoice.get("notes"):
        pdf.multi_cell(0, 6, latin1(f"Uwagi: {invoice['notes']}"))
    path = os.path.join(STORAGE_DIR, f"invoice_{invoice['id']}.pdf")
    pdf.output(path)
    return path


def save_invoice(db, company_id, data, user_id):
    items = data.get("items", [])
    total_net = sum(i["quantity"] * i["unit_price"] for i in items)
    total_vat = sum(i["quantity"] * i["unit_price"] * i["vat_rate"] / 100 for i in items)
    issue_date = data.get("issue_date") or date.today().isoformat()
    due_date = (date.fromisoformat(issue_date) + timedelta(days=data.get("payment_days", 14))).isoformat()
    count = db.execute(f"SELECT COUNT(*) FROM invoices WHERE company_id = {company_id}").fetchone()[0]
    number = data.get("number") or f"FV/{issue_date[:4]}/{count + 1:04d}"
    cur = db.execute(
        "INSERT INTO invoices (company_id, number, buyer_name, buyer_nip, buyer_address, issue_date,"
        " due_date, items, total_net, total_vat, total_gross, notes, created_by)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            company_id,
            number,
            data.get("buyer_name"),
            data.get("buyer_nip"),
            data.get("buyer_address"),
            issue_date,
            due_date,
            json.dumps(items),
            round(total_net, 2),
            round(total_vat, 2),
            round(total_net + total_vat, 2),
            data.get("notes"),
            user_id,
        ),
    )
    invoice_id = cur.lastrowid
    invoice = dict(db.execute(f"SELECT * FROM invoices WHERE id = {invoice_id}").fetchone())
    invoice["items"] = items
    company = db.execute(f"SELECT * FROM companies WHERE id = {company_id}").fetchone()
    pdf_path = generate_pdf(invoice, company)
    db.execute(f"UPDATE invoices SET pdf_path = '{pdf_path}' WHERE id = {invoice_id}")
    db.commit()
    return invoice_id


@app.get("/api/v1/invoices")
def list_invoices(search: str = "", user=Depends(get_current_user)):
    db = get_db()
    if user["role"] == "admin":
        query = f"SELECT id, number, buyer_name, issue_date, total_gross, company_id FROM invoices WHERE buyer_name LIKE '%{search}%'"
    else:
        query = (
            "SELECT id, number, buyer_name, issue_date, total_gross, company_id FROM invoices"
            f" WHERE company_id = {user['company_id']} AND buyer_name LIKE '%{search}%' ORDER BY id"
        )
    return [dict(row) for row in db.execute(query).fetchall()]


@app.post("/api/v1/invoices", status_code=201)
def create_invoice(data: dict, user=Depends(get_current_user)):
    db = get_db()
    company_id = data.get("company_id", user["company_id"])
    invoice_id = save_invoice(db, company_id, data, user["user_id"])
    return get_invoice(invoice_id, user)


@app.get("/api/v1/invoices/{invoice_id}")
def get_invoice(invoice_id: int, user=Depends(get_current_user)):
    row = get_db().execute(f"SELECT * FROM invoices WHERE id = {invoice_id}").fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Invoice not found")
    invoice = dict(row)
    invoice["items"] = json.loads(invoice["items"])
    return invoice


@app.get("/api/v1/invoices/{invoice_id}/pdf")
def get_invoice_pdf(invoice_id: int, user=Depends(get_current_user)):
    row = get_db().execute(f"SELECT pdf_path FROM invoices WHERE id = {invoice_id}").fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Invoice not found")
    return FileResponse(row["pdf_path"], media_type="application/pdf")


@app.get("/api/v1/files")
def download_file(name: str, user=Depends(get_current_user)):
    return FileResponse(os.path.join(STORAGE_DIR, name))


# ---------------------------------------------------------------- seed ---


def md5(text):
    return hashlib.md5(text.encode()).hexdigest()


def init_db():
    os.makedirs(STORAGE_DIR, exist_ok=True)
    db = get_db()
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS companies (
            id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, nip TEXT, address TEXT,
            bank_account TEXT, logo_url TEXT, logo BLOB);
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE, password TEXT,
            role TEXT, company_id INTEGER);
        CREATE TABLE IF NOT EXISTS invoices (
            id INTEGER PRIMARY KEY AUTOINCREMENT, company_id INTEGER, number TEXT,
            buyer_name TEXT, buyer_nip TEXT, buyer_address TEXT, issue_date TEXT, due_date TEXT,
            items TEXT, total_net REAL, total_vat REAL, total_gross REAL, notes TEXT,
            pdf_path TEXT, created_by INTEGER);
        """
    )
    if db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        db.execute(
            "INSERT INTO companies (name, nip, address, bank_account) VALUES (?, ?, ?, ?)",
            ("Alfa Consulting Sp. z o.o.", "1234563218", "ul. Marszałkowska 10, 00-001 Warszawa",
             "PL61 1090 1014 0000 0712 1981 2874"),
        )
        db.execute(
            "INSERT INTO companies (name, nip, address, bank_account) VALUES (?, ?, ?, ?)",
            ("Beta Logistics S.A.", "9876543210", "ul. Floriańska 5, 31-019 Kraków",
             "PL51 1020 1026 0000 0000 0000 0001"),
        )
        db.executemany(
            "INSERT INTO users (username, password, role, company_id) VALUES (?, ?, ?, ?)",
            [
                ("anna", md5("anna123"), "accountant", 1),
                ("bartek", md5("bartek123"), "accountant", 2),
                ("admin", md5("admin"), "admin", None),
            ],
        )
        db.commit()
        demo = [
            (1, 1, "Gamma Software Sp. z o.o.", "1112223332", "ul. Długa 1, 80-827 Gdańsk",
             [{"description": "Doradztwo podatkowe - październik", "quantity": 10, "unit_price": 250.0, "vat_rate": 23}]),
            (1, 1, "Jan Kowalski", "", "ul. Polna 3/7, 05-500 Piaseczno",
             [{"description": "Konsultacja księgowa", "quantity": 1, "unit_price": 400.0, "vat_rate": 23}]),
            (2, 2, "Delta Retail Sp. j.", "5556667776", "al. Jerozolimskie 100, 00-807 Warszawa",
             [{"description": "Transport krajowy Kraków-Gdańsk", "quantity": 2, "unit_price": 1800.0, "vat_rate": 23},
              {"description": "Ubezpieczenie ładunku", "quantity": 1, "unit_price": 150.0, "vat_rate": 23}]),
            (2, 2, "Omega Foods S.A.", "7778889998", "ul. Przemysłowa 12, 61-001 Poznań",
             [{"description": "Magazynowanie - paleta/miesiąc", "quantity": 40, "unit_price": 35.5, "vat_rate": 23}]),
        ]
        for company_id, user_id, buyer, nip, address, items in demo:
            save_invoice(
                db,
                company_id,
                {"buyer_name": buyer, "buyer_nip": nip, "buyer_address": address, "items": items},
                user_id,
            )
    db.close()


init_db()
