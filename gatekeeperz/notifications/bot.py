"""Telegram bot commands (chat -> app)."""
import time
from datetime import date, timedelta

from gatekeeperz import tracing
from gatekeeperz.core.settings import cfg_all, get_setting, set_setting
from gatekeeperz.notifications.report import build_report
from gatekeeperz.notifications.telegram import TgConn
from gatekeeperz.notifications.template import WARNING, message

BOT_HELP = ("🔵 <b>GateKeeperZ commands</b>\n<blockquote>"
            "<b>report</b>: today's report\n"
            "<b>report yesterday</b> (or <b>yesterday</b>): yesterday's report\n"
            "<b>report 2026-11-15</b>: the report for that day\n"
            "<b>help</b>: this list</blockquote>")
BOT_MAX_AGE = 300          # ignore messages older than this (e.g. sent while the app was down)
BOT_WAIT = 50              # seconds Telegram holds each getUpdates open when there is nothing new


def bot_reply(text):
    """Answer one message typed to the bot. Returns the reply text, or None to stay silent."""
    words = text.strip().lower().split()
    if not words:
        return None
    cmd = words[0].lstrip("/").split("@")[0]       # "/report@MyBot" -> "report"
    arg = words[1] if len(words) > 1 else ""
    if cmd in ("help", "start"):
        return BOT_HELP
    if cmd == "yesterday":
        cmd, arg = "report", "yesterday"
    if cmd != "report":
        return "I didn't understand that.\n\n" + BOT_HELP
    today = date.today()
    if arg in ("", "today"):
        day = today
    elif arg == "yesterday":
        day = today - timedelta(days=1)
    else:
        try:
            day = date.fromisoformat(arg)
        except ValueError:
            return "Use a date like <b>report 2026-11-15</b>."
        if day > today:
            return "That day hasn't happened yet."
    return build_report(day)


def bot_listener():
    """Long-polls Telegram for messages to the bot and answers commands from the saved chat only.
    Uses one kept-alive connection and a long wait, so an idle bot costs only a few MB a day."""
    time.sleep(15)
    tg, menu_for = TgConn(), None
    while True:
        tracing.cycle()
        c = cfg_all()
        token, chat = c["tg_token"], str(c["tg_chat"]).strip()
        if not (c["tg_cmds"] and token and chat):
            tg.close()
            time.sleep(30)
            continue
        bot_id = token.split(":")[0]
        try:
            if menu_for != token:              # show the commands in Telegram's "/" menu
                tg.call(token, "setMyCommands", {"commands": [
                    {"command": "report", "description": "Today's usage report"},
                    {"command": "yesterday", "description": "Yesterday's usage report"},
                    {"command": "help", "description": "List the commands"}]}, timeout=15)
                menu_for = token
            saved = (get_setting("tg_offset") or "").split(":")
            offset = int(saved[1]) if len(saved) == 2 and saved[0] == bot_id else 0
            status, res = tg.call(token, "getUpdates", {"offset": offset, "timeout": BOT_WAIT,
                                                        "allowed_updates": ["message"]}, timeout=BOT_WAIT + 15)
            if status == 409:                   # a webhook is set on this bot; getUpdates can't run alongside it
                print("Telegram bot commands: the bot has a webhook set; remove it (deleteWebhook) to use commands")
                tg.close()
                time.sleep(300)
                continue
            if status != 200:
                print("Telegram getUpdates failed:", res.get("description", f"HTTP {status}"))
                tg.close()
                time.sleep(30)
                continue
            for upd in res.get("result", []):
                set_setting("tg_offset", f"{bot_id}:{upd['update_id'] + 1}")   # mark first: never answer twice
                msg = upd.get("message") or {}
                if str(msg.get("chat", {}).get("id")) != chat or not msg.get("text"):
                    continue                    # only the saved chat may ask for reports
                if time.time() - msg.get("date", 0) > BOT_MAX_AGE:
                    continue
                try:
                    reply = bot_reply(msg["text"])
                except Exception as exc:
                    print("Bot command error:", exc)
                    reply = message(WARNING, "Could not build the report", rows=[("Error", exc)])
                if reply:                       # answer over the same open connection
                    st, out = tg.call(token, "sendMessage", {"chat_id": chat, "text": reply[:4000], "parse_mode": "HTML",
                                                             "disable_web_page_preview": True}, timeout=15)
                    if st != 200:
                        print("Telegram reply failed:", out.get("description", f"HTTP {st}"))
        except Exception as exc:
            print("Telegram getUpdates failed:", exc)
            tg.close()
            time.sleep(30)
