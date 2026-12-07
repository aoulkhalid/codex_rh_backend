"""Demo data for ~50 club members. NEVER hardcoded in the app: this is a separate, opt-in script.

    DEMO_PASSWORD='...' python -m scripts.seed_demo

It goes through the real services (permissions, audit log, notifications), so the demo data is a genuine history.
Refuses to run when ENVIRONMENT=production or when the database already holds members."""
import os
import random
import sys
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select, text

from app.core.config import get_settings
from app.core.db import SessionLocal
from app.models import User
from app.services import auth as auth_svc
from app.services import evaluations as ev
from app.services import tasks as tk
from app.services import users as us
from app.services.audit import RequestMeta

META = RequestMeta(ip="seed", user_agent="seed_demo", request_id="seed")
DOMAIN = "demo.clubrh.org"
FIRST = ["Salma", "Yassine", "Meryem", "Anas", "Imane", "Omar", "Hajar", "Mehdi", "Khadija", "Ayoub", "Sara", "Zakaria", "Nada",
         "Reda", "Ghita", "Amine", "Loubna", "Hamza", "Soukaina", "Walid", "Rim", "Othmane", "Ikram", "Badr", "Chaimae", "Younes",
         "Aya", "Ilyas", "Btissam", "Taha", "Manal", "Soufiane", "Kawtar", "Adil", "Houda", "Nabil", "Zineb", "Marouane", "Asmae", "Hicham"]
LAST = ["Bennani", "Amrani", "Alaoui", "El Fassi", "Tazi", "Idrissi", "Berrada", "Chraibi", "Lahlou", "Benjelloun", "Kettani",
        "Ouazzani", "Sebti", "Naciri", "Filali", "Mansouri", "Zniber", "Bouazza", "Slaoui", "Haddad", "Tahiri", "Lamrani", "Skalli"]
GOOD = ["Très bonne implication cette semaine.", "Travail soigné et livré à temps.", "Excellente collaboration avec l'équipe.",
        "A pris l'initiative d'animer un atelier.", "Communication claire et efficace.", "Progrès notables sur la qualité du travail."]
BAD = ["Absences répétées aux réunions.", "Deux échéances manquées ce mois-ci.", "Manque de communication avec la cellule.",
       "Participation insuffisante aux activités.", "Qualité du travail à améliorer."]
TASKS = [("Atelier Next.js pour débutants", 1, "high"), ("Mise à jour du site du club", 1, "medium"), ("Hackathon interne : cadrage", 1, "urgent"),
         ("Formation Git & GitHub", 1, "medium"), ("Correction des bugs du portail", 1, "low"), ("Organisation de la journée portes ouvertes", 2, "high"),
         ("Réunion mensuelle du club", 2, "medium"), ("Partenariat avec une entreprise locale", 2, "high"), ("Logistique du forum étudiant", 2, "urgent"),
         ("Plan de communication du semestre", 2, "medium"), ("Visuels de la journée portes ouvertes", 3, "high"),
         ("Couverture photo du hackathon", 3, "medium"), ("Montage vidéo de présentation du club", 3, "medium"),
         ("Calendrier des publications réseaux sociaux", 3, "low"), ("Charte graphique 2027", 3, "high")]


def accounts(r: random.Random):
    names = [f"{f} {l}" for f in FIRST for l in LAST]
    r.shuffle(names)
    return names


def slug(name: str) -> str:
    return (name.lower().replace(" ", ".").replace("é", "e").replace("è", "e").replace("'", ""))


def main() -> int:
    pw = os.environ.get("DEMO_PASSWORD")
    if get_settings().environment == "production" or not pw:
        print("Refusing: set DEMO_PASSWORD and do not run with ENVIRONMENT=production.", file=sys.stderr)
        return 2
    auth_svc.validate_password_policy(pw)
    r = random.Random(2026)
    now = auth_svc.now()
    names = accounts(r)
    with SessionLocal() as db:
        if db.scalar(select(func.count()).select_from(User).where(User.role_id == 9)):
            print("Members already exist; aborting to avoid duplicates.", file=sys.stderr)
            return 1
        president = db.scalar(select(User).where(User.role_id == 1, User.status == "active"))
        if president is None:
            from app.core.security import hash_password
            from app.services.audit import record_audit
            president = User(full_name="Nadia Cherkaoui", email=f"president@{DOMAIN}", password_hash=hash_password(pw), role_id=1, must_change_password=False)
            db.add(president)
            db.flush()
            record_audit(db, action="user.create", actor=president, target_type="user", target_id=president.id,
                         new={"email": president.email, "role": "president", "bootstrap": True, "demo": True}, meta=META)
            db.commit()
            db.refresh(president)
        P = president

        def create(role, name, cell=None):
            u = us.create_user(db, P, META, full_name=name, email=f"{slug(name)}@{DOMAIN}", password=pw, role_code=role, cell_id=cell)
            db.commit()
            return u

        rh = create("rh_manager", "Karim Benslimane")
        bureau = {"vice_president": create("vice_president", "Salma Lahlou"), "treasurer": create("treasurer", "Omar Berrada"),
                  "supervisor": create("supervisor", "Hajar Tazi")}
        resp = {1: create("coding_responsible", "Yassine El Fassi"), 2: create("comm_event_responsible", "Meryem Sebti"),
                3: create("media_responsible", "Anas Chraibi")}
        plan = [1] * 22 + [2] * 15 + [3] * 13                 # deliberately uneven: the distribution is configurable
        members = []
        for cell in plan:
            n = next(x for x in names if f"{slug(x)}@{DOMAIN}" not in {m.email for m in members} and x not in ("Karim Benslimane", "Salma Lahlou", "Omar Berrada", "Hajar Tazi", "Yassine El Fassi", "Meryem Sebti", "Anas Chraibi"))
            names.remove(n)
            members.append(create("member", n, cell))
        for m in r.sample(members, 4):                         # a few inactive accounts
            us.set_status(db, rh, META, m, active=False, reason="Départ du club (démo)")
            db.commit()
        active = [m for m in members if m.is_active]

        # evaluation history over the last 10 weeks (timestamps are backdated for realistic charts)
        score = {m.id: 5.0 for m in active}
        events = []
        for m in active:
            if r.random() < 0.75:
                for _ in range(r.randint(1, 4)):
                    events.append((now - timedelta(days=r.randint(1, 70), hours=r.randint(0, 23)), m))
        for when, m in sorted(events, key=lambda e: e[0]):
            delta = r.choice([-2, -1.5, -1, -0.5, 0.5, 1, 1.5, 2, 2.5])
            new = round(min(10, max(0, score[m.id] + delta)), 1)
            ev.create_evaluation(db, r.choice([P, rh]), META, member_id=m.id, new_score=new,
                                 comment=r.choice(GOOD if new >= score[m.id] else BAD), category_id=r.randint(1, 7), created_at=when)
            score[m.id] = new
            db.commit()
        for b, s in ((bureau["treasurer"], 7.5), (bureau["vice_president"], 8.0), (resp[1], 6.5), (resp[3], 7.0)):
            ev.create_evaluation(db, P, META, member_id=b.id, new_score=s, comment="Bilan de mi-mandat : bon engagement.", category_id=2)
            db.commit()
        for cell, who in resp.items():
            for m in [x for x in active if x.cell_id == cell][:3]:
                ev.add_observation(db, who, META, m, r.choice(GOOD + BAD))
                db.commit()
        ev.add_decision(db, P, META, member_id=r.choice(active).id, decision_type="Félicitations", reason="Contribution remarquable au hackathon.")
        db.commit()

        # tasks: mix of statuses, some overdue
        for i, (title, cell, prio) in enumerate(TASKS):
            creator = r.choice([rh, resp[cell], P])
            deadline = now + timedelta(days=r.choice([-9, -3, 2, 5, 9, 15, 25]))
            t = tk.create_task(db, creator, META, title=title, description="Tâche de démonstration.", priority=prio,
                               deadline=deadline, cell_id=cell)
            db.commit()
            kind = i % 4
            if kind in (0, 1):
                tk.set_status(db, P, META, t["id"], "in_progress", None); db.commit()
            if kind == 0:
                tk.set_status(db, P, META, t["id"], "completed", "Livré dans les temps, retours positifs."); db.commit()
        tk.create_task(db, P, META, title="Bilan financier du semestre", priority="high", deadline=now + timedelta(days=7),
                       assignee_ids=[bureau["treasurer"].id]); db.commit()

        # let demo people log in straight away (real accounts keep must_change_password = true)
        db.execute(text("UPDATE users SET must_change_password = false WHERE email LIKE :d"), {"d": f"%@{DOMAIN}"})
        db.commit()
    print("Demo data created. All demo accounts use DEMO_PASSWORD.")
    print(f"  Président        : {P.email}\n  Responsable RH   : {rh.email}\n  Vice-présidente  : {bureau['vice_president'].email}")
    print(f"  Resp. Coding     : {resp[1].email}\n  Un membre        : {active[0].email}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
