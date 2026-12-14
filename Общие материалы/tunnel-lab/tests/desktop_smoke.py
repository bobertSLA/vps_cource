"""Display the desktop briefly and verify that Tk mapped the normal UI."""

import tkinter as tk

from clients import desktop


def main():
    original = tk.Tk
    result = []

    def instrumented_tk():
        root = original()

        def verify():
            result.append(root.title() == "Клиент учебного стенда" and root.winfo_ismapped())
            root.destroy()

        root.after(350, verify)
        return root

    tk.Tk = instrumented_tk
    try:
        desktop.main()
    finally:
        tk.Tk = original
    if result != [1]:
        raise RuntimeError("desktop did not map its window")
    print("Desktop Tk: window mapped and smoke check passed.")


if __name__ == "__main__":
    main()