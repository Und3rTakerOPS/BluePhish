import csv
import sqlite3
from typing import Any, Callable


class Reporter:
    def __init__(
        self,
        database: Any,
        security_analyzer: Any,
        now_iso: Callable[[], str],
        normalize_username_hash: Callable[[str], str],
        write_json: Callable[[str, dict[str, Any]], None],
        write_clicks_csv: Callable[..., int],
        write_logins_csv: Callable[..., int],
        log_event: Callable[..., None],
        logger: Any,
    ):
        self.database = database
        self.security_analyzer = security_analyzer
        self.now_iso = now_iso
        self.normalize_username_hash = normalize_username_hash
        self.write_json = write_json
        self.write_clicks_csv = write_clicks_csv
        self.write_logins_csv = write_logins_csv
        self.log_event = log_event
        self.logger = logger

    def _mask_password(self, password: str) -> str:
        if not password:
            return ""
        if len(password) <= 2:
            return "*" * len(password)
        return password[0] + ("*" * (len(password) - 2)) + password[-1]

    def _privacy_safe_click(self, row: sqlite3.Row) -> dict:
        return {
            "id": row["id"],
            "user_id": row["user_id"],
            "endpoint": row["endpoint"],
            "trusted": row["trusted"],
            "time": row["time"],
        }

    def _privacy_safe_login(self, row: sqlite3.Row) -> dict:
        username_hash = self.normalize_username_hash(str(row["username_hash"] or row["username"] or ""))
        return {
            "id": row["id"],
            "user_id": row["user_id"],
            "username_hash": username_hash,
            "password_len": row["password_len"],
            "trusted": row["trusted"],
            "time": row["time"],
        }

    def _write_training_csv(self, analysis: dict, path: str = "training_report.csv") -> int:
        rows = analysis.get("training_last_actions", [])
        with open(path, "w", encoding="utf-8", newline="") as handle:
            writer = csv.writer(handle)
            writer.writerow([
                "generated_at",
                "user_id",
                "department",
                "scenario",
                "action",
                "trusted",
                "risk_score_user",
                "risk_band_user",
                "time",
            ])

            user_risk = {entry["user_id"]: entry for entry in analysis.get("training_user_risk", [])}
            generated_at = self.now_iso()
            for row in rows:
                risk = user_risk.get(row["user_id"], {"risk_score": 0.0, "risk_band": "low"})
                writer.writerow([
                    generated_at,
                    row["user_id"],
                    row["department"],
                    row["scenario"],
                    row["action"],
                    "yes" if row["trusted"] else "no",
                    risk["risk_score"],
                    risk["risk_band"],
                    row["time"],
                ])
        return len(rows)

    def generate(self, privacy_safe: bool = True) -> None:
        clicks = self.database.get_clicks()
        logins = self.database.get_logins()
        analysis = self.security_analyzer.compute()

        print("\n===== REPORT =====\n")
        print(f"Total clicks: {len(clicks)}")
        print(f"Submitted credentials: {len(logins)}")
        print(f"Click rate: {analysis['click_rate_percent']}%")
        print(f"Compromise rate: {analysis['compromise_rate_percent']}%")

        print("\nTop IP")
        for ip, count in analysis["top_ips"]:
            print(f"{ip} -> {count}")

        print("\nLast 10 clicks")
        for row in clicks[:10]:
            print(
                f"id={row['id']} user={row['user_id']} ip={row['ip']} "
                f"xy=({row['click_x']},{row['click_y']}) endpoint={row['endpoint']} t={row['time']}"
            )

        print("\nLast 10 logins")
        for row in logins[:10]:
            print(
                f"id={row['id']} user={row['user_id']} username={row['username']} "
                f"password={self._mask_password(row['password'])} pw_len={row['password_len']} "
                f"trusted={row['trusted']} ip={row['ip']} t={row['time']}"
            )

        payload = {
            "generated_at": self.now_iso(),
            "version": "2.0",
            "summary": {
                "click_count": len(clicks),
                "login_count": len(logins),
                "unique_clicked_users": analysis["unique_clicked_users"],
                "unique_compromised_users": analysis["unique_compromised_users"],
            },
            "analysis": analysis,
            "privacy_safe": privacy_safe,
            "last_clicks": (
                [self._privacy_safe_click(r) for r in clicks[:20]]
                if privacy_safe
                else [dict(r) for r in clicks[:20]]
            ),
            "last_logins": (
                [self._privacy_safe_login(r) for r in logins[:20]]
                if privacy_safe
                else [dict(r) for r in logins[:20]]
            ),
        }
        self.write_json("report.json", payload)

        clicks_csv_rows = [dict(row) for row in clicks[:500]]
        logins_csv_rows = []
        for row in logins[:500]:
            username_hash = self.normalize_username_hash(str(row["username_hash"] or row["username"] or ""))
            logins_csv_rows.append(
                {
                    "id": row["id"],
                    "user_id": row["user_id"],
                    "username_hash": username_hash,
                    "password_len": row["password_len"],
                    "ip": row["ip"],
                    "trusted": row["trusted"],
                    "time": row["time"],
                }
            )

        click_csv_count = self.write_clicks_csv(clicks_csv_rows)
        login_csv_count = self.write_logins_csv(logins_csv_rows)
        csv_count = self._write_training_csv(analysis)
        print("\nJSON report saved to report.json")
        print(f"Training CSV report saved to training_report.csv (rows={csv_count})")
        print(f"Click CSV report saved to clicks_report.csv (rows={click_csv_count})")
        print(f"Login CSV report saved to logins_report.csv (rows={login_csv_count})")
        print(f"Privacy-safe mode: {privacy_safe}")
        self.log_event(
            self.logger,
            20,
            "report.generated",
            privacy_safe=privacy_safe,
            clicks=len(clicks),
            logins=len(logins),
            training_rows=csv_count,
        )
