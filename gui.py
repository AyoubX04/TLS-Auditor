
import tkinter as tk
from tkinter import ttk, messagebox
import threading
import queue

from modules.tls_scanner import scan_tls
from modules.certificate import get_certificate_info
from modules.security_checks import check_security
from modules.score_calculator import calculate_score, get_rating
from modules.report_generator import generate_reports


events = queue.Queue()
results = []


def load_websites():

    try:
        with open("websites.txt", "r", encoding="utf-8") as file:
            return [
                line.strip()
                for line in file
                if line.strip()
            ]
    except FileNotFoundError:
        return []


def add_website():

    website = website_entry.get().strip()

    if not website:
        messagebox.showwarning("Warning", "Enter a website.")
        return

    if "://" in website or "/" in website:
        messagebox.showwarning(
            "Invalid website",
            "Enter a hostname, such as google.com."
        )
        return

    existing = website_list.get(0, tk.END)

    if website in existing:
        messagebox.showwarning(
            "Duplicate",
            "This website is already in the list."
        )
        return

    website_list.insert(tk.END, website)
    website_entry.delete(0, tk.END)


def remove_website():

    selected = website_list.curselection()

    if not selected:
        messagebox.showwarning(
            "Warning",
            "Select a website to remove."
        )
        return

    website_list.delete(selected[0])


def scan_worker(websites):

    scanned_results = []

    try:
        for website in websites:

            tls_result = scan_tls(website)
            cert_result = get_certificate_info(website)

            findings = check_security(
                tls_result,
                cert_result
            )

            score = calculate_score(findings)
            rating = get_rating(score)

            result = {
                "website": website,
                "tls": tls_result,
                "certificate": cert_result,
                "findings": findings,
                "score": score,
                "rating": rating
            }

            scanned_results.append(result)

            events.put(("result", result))

        if scanned_results:
            json_file, txt_file = generate_reports(
                scanned_results
            )

            events.put(("done", (json_file, txt_file)))

    except Exception as error:
        events.put(("error", str(error)))

    finally:
        events.put(("finished", None))


def start_scan():

    websites = list(website_list.get(0, tk.END))

    if not websites:
        messagebox.showwarning(
            "Warning",
            "Add at least one website."
        )
        return

    results.clear()

    for item in result_table.get_children():
        result_table.delete(item)

    details_text.delete("1.0", tk.END)

    scan_button.config(state=tk.DISABLED)
    progress.start(10)
    status_label.config(text="Scanning websites...")

    thread = threading.Thread(
        target=scan_worker,
        args=(websites,),
        daemon=True
    )

    thread.start()


def show_details(event=None):

    selected = result_table.selection()

    if not selected:
        return

    index = result_table.index(selected[0])

    if index >= len(results):
        return

    result = results[index]

    details_text.delete("1.0", tk.END)

    tls = result["tls"]
    cert = result["certificate"]

    details_text.insert(
        tk.END,
        f"WEBSITE: {result['website']}\n"
        f"SECURITY SCORE: {result['score']}/100\n"
        f"RATING: {result['rating']}\n\n"
    )

    details_text.insert(
        tk.END,
        "TLS INFORMATION\n"
        f"Status: {tls.get('status')}\n"
        f"Negotiated version: {tls.get('tls_version')}\n"
        f"Supported versions: {tls.get('supported_versions')}\n"
        f"Cipher: {tls.get('cipher')}\n"
        f"Certificate verified: {tls.get('certificate_verified')}\n\n"
    )

    details_text.insert(
        tk.END,
        "CERTIFICATE INFORMATION\n"
        f"Subject: {cert.get('subject')}\n"
        f"Issuer: {cert.get('issuer')}\n"
        f"Valid from: {cert.get('valid_from')}\n"
        f"Valid until: {cert.get('valid_until')}\n"
        f"Serial number: {cert.get('serial_number')}\n"
        f"Signature algorithm: {cert.get('signature_algorithm')}\n"
        f"Public key: {cert.get('public_key_type')} "
        f"({cert.get('public_key_size')} bits)\n"
        f"SAN count: {len(cert.get('san', []))}\n\n"
    )

    details_text.insert(tk.END, "SECURITY FINDINGS\n")

    for finding in result["findings"]:
        details_text.insert(
            tk.END,
            f"[{finding['severity']}] "
            f"{finding['issue']}: "
            f"{finding['details']}\n"
        )


def process_events():

    try:
        while True:

            event_type, data = events.get_nowait()

            if event_type == "result":

                results.append(data)

                result_table.insert(
                    "",
                    tk.END,
                    values=(
                        data["website"],
                        data["tls"].get("tls_version"),
                        "Verified" if data["tls"].get(
                            "certificate_verified"
                        ) else "Failed",
                        f"{data['score']}/100",
                        data["rating"]
                    )
                )

            elif event_type == "done":

                json_file, txt_file = data

                status_label.config(
                    text=f"Completed. Reports saved in {json_file} and {txt_file}"
                )

            elif event_type == "error":

                messagebox.showerror("Scan error", data)

            elif event_type == "finished":

                progress.stop()
                scan_button.config(state=tk.NORMAL)

                if results:
                    status_label.config(
                        text="Audit completed successfully."
                    )
                else:
                    status_label.config(
                        text="Audit finished without results."
                    )

                return

    except queue.Empty:
        pass

    root.after(100, process_events)


# Main window
root = tk.Tk()
root.title("TLS Auditor - Security Audit Tool")
root.geometry("1100x800")
root.minsize(900, 650)

style = ttk.Style()
style.theme_use("clam")

style.configure(
    "Title.TLabel",
    font=("Arial", 22, "bold")
)

style.configure(
    "Treeview",
    rowheight=28,
    font=("Arial", 10)
)

style.configure(
    "Treeview.Heading",
    font=("Arial", 10, "bold")
)

# Heading
title_label = ttk.Label(
    root,
    text="TLS AUDITOR",
    style="Title.TLabel"
)
title_label.pack(pady=15)

subtitle = ttk.Label(
    root,
    text="Website TLS Security Assessment Tool"
)
subtitle.pack(pady=2)

# Website management
website_frame = ttk.LabelFrame(
    root,
    text="Website Management",
    padding=10
)
website_frame.pack(
    fill=tk.X,
    padx=20,
    pady=10
)

website_entry = ttk.Entry(website_frame, width=40)
website_entry.pack(side=tk.LEFT, padx=5)

add_button = ttk.Button(
    website_frame,
    text="Add Website",
    command=add_website
)
add_button.pack(side=tk.LEFT, padx=5)

remove_button = ttk.Button(
    website_frame,
    text="Remove Selected",
    command=remove_website
)
remove_button.pack(side=tk.LEFT, padx=5)

# Website list
list_frame = ttk.LabelFrame(
    root,
    text="Websites to Scan",
    padding=10
)
list_frame.pack(
    fill=tk.X,
    padx=20,
    pady=5
)

website_list = tk.Listbox(
    list_frame,
    height=5,
    font=("Arial", 11)
)
website_list.pack(fill=tk.X)

for website in load_websites():
    website_list.insert(tk.END, website)

# Scan button
scan_button = ttk.Button(
    root,
    text="START SECURITY AUDIT",
    command=start_scan
)
scan_button.pack(pady=15)

progress = ttk.Progressbar(
    root,
    mode="indeterminate"
)
progress.pack(fill=tk.X, padx=20)

status_label = ttk.Label(
    root,
    text="Ready to scan."
)
status_label.pack(pady=8)

# Results table
result_frame = ttk.LabelFrame(
    root,
    text="Scan Results",
    padding=10
)
result_frame.pack(
    fill=tk.BOTH,
    expand=True,
    padx=20,
    pady=10
)

columns = (
    "website",
    "tls",
    "certificate",
    "score",
    "rating"
)

result_table = ttk.Treeview(
    result_frame,
    columns=columns,
    show="headings"
)

result_table.heading("website", text="Website")
result_table.heading("tls", text="TLS Version")
result_table.heading("certificate", text="Certificate")
result_table.heading("score", text="Score")
result_table.heading("rating", text="Rating")

result_table.column("website", width=220)
result_table.column("tls", width=120)
result_table.column("certificate", width=130)
result_table.column("score", width=100)
result_table.column("rating", width=150)

result_table.pack(
    fill=tk.BOTH,
    expand=True
)

result_table.bind(
    "<<TreeviewSelect>>",
    show_details
)

# Details
details_frame = ttk.LabelFrame(
    root,
    text="Website Security Details",
    padding=10
)
details_frame.pack(
    fill=tk.BOTH,
    expand=True,
    padx=20,
    pady=10
)

details_text = tk.Text(
    details_frame,
    height=12,
    font=("Consolas", 10),
    wrap=tk.WORD
)
details_text.pack(
    fill=tk.BOTH,
    expand=True
)

root.after(100, process_events)

root.mainloop()
