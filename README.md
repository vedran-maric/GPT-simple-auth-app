# Simple Auth App

Jednostavna Node.js/Express aplikacija za registraciju, prijavu, profil korisnika i administratorsku stranicu.

## Tehnologije

- Node.js
- Express
- SQLite
- EJS
- bcryptjs
- express-session

## Pokretanje

```bash
npm install
npm start
```

Zatim otvori:

```text
http://localhost:3000
```

## Demo admin korisnik

```text
Email: admin@example.com
Lozinka: Admin123!
```

## Funkcionalnosti

- Registracija korisnika
- Prijava korisnika
- Odjava korisnika
- Profil korisnika
- Admin stranica s popisom svih korisnika
- Hashiranje lozinki pomoću bcrypta
- SQLite baza podataka
- Osnovna validacija imena, emaila i lozinke
- Zaštita ruta pomoću sesije

## Napomena za sigurnosnu analizu

Ovo je namjerno jednostavna aplikacija pogodna za testiranje alata za sigurnosnu analizu. Za stvarnu produkciju dodatno bi trebalo dodati CSRF zaštitu, rate limiting, sigurniji session secret kroz `.env`, HTTPS, bolju politiku lozinki i dodatna sigurnosna HTTP zaglavlja.
