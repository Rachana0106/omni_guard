from plyer import notification

def notify_user(title: str, message: str):
    notification.notify(
        title=f"🛡️ OMNI-GUARD: {title}",
        message=message[:250],
        app_name="OMNI-GUARD",
        timeout=6
    )