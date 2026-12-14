import subprocess
import tkinter as tk
from tkinter import filedialog, ttk

from clients.profile import EXTENSIONS
from clients.session import Session, device_status


def main():
    window = tk.Tk()
    window.title("Клиент учебного стенда")
    window.geometry("510x270")
    area = ttk.Frame(window, padding=18)
    area.pack(fill="both", expand=True)
    session = Session()
    protocol = tk.StringVar(value="wireguard")
    status = tk.StringVar(value=session.status())
    ident = tk.StringVar()
    ttk.Combobox(area, textvariable=protocol, values=list(EXTENSIONS),
                 state="readonly").grid(row=0, column=0, sticky="ew")

    def safe(action):
        try:
            result = action()
            status.set(result or session.status())
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            status.set(str(error))

    def load():
        path = filedialog.askopenfilename(filetypes=[("Профиль", "*" + EXTENSIONS[protocol.get()])])
        if path:
            session.load(protocol.get(), path)

    def close():
        safe(session.stop)
        if not session.running():
            window.destroy()

    def api_status():
        row = device_status(int(ident.get()))
        return f"На ноде: {row['applied']}. Цель: {row['desired']}."

    buttons = (("Импорт файла", load), ("Подключить", session.start), ("Отключить", session.stop),
               ("Статус движка", session.status))
    for index, (label, action) in enumerate(buttons, start=1):
        ttk.Button(area, text=label, command=lambda f=action: safe(f)).grid(row=index // 2, column=index % 2, pady=4)
    ttk.Entry(area, textvariable=ident, width=20).grid(row=3, column=0)
    ttk.Button(area, text="Проверить ID на ноде", command=lambda: safe(api_status)).grid(row=3, column=1)
    ttk.Label(area, textvariable=status, wraplength=460).grid(row=4, column=0, columnspan=2, pady=15)
    window.protocol("WM_DELETE_WINDOW", close)
    window.mainloop()


if __name__ == "__main__":
    main()