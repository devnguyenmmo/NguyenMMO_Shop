import os


async def start(update, context):
    from telegram import KeyboardButton, ReplyKeyboardMarkup, WebAppInfo

    button = KeyboardButton(
        text="Mở web",
        web_app=WebAppInfo(url=os.environ.get("CHECKV1_WEBAPP_URL", ""))
    )

    keyboard = ReplyKeyboardMarkup(
        [[button]],
        resize_keyboard=True
    )

    await update.message.reply_text(
        "Bấm nút bên dưới để mở web:",
        reply_markup=keyboard
    )


def main():
    from telegram.ext import ApplicationBuilder, CommandHandler

    bot_token = (os.environ.get("CHECKV1_BOT_TOKEN") or "").strip()
    if not bot_token:
        raise RuntimeError("CHECKV1_BOT_TOKEN environment variable must be set.")
    app = ApplicationBuilder().token(bot_token).build()
    app.add_handler(CommandHandler("start", start))
    app.run_polling()


if __name__ == "__main__":
    main()
