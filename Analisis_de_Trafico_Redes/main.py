import sys
import subprocess
import tkinter as tk
from tkinter import messagebox, filedialog, scrolledtext
from scapy.all import sniff, rdpcap, wrpcap, Packet

REQUIREMENTS = ["scapy", "matplotlib", "pandas"]

def install_packages():
    try:
        for package in REQUIREMENTS:
            subprocess.check_call([sys.executable, "-m", "pip", "install", package])
        messagebox.showinfo("Éxito", "Todos los paquetes se instalaron correctamente.")
    except Exception as e:
        messagebox.showerror("Error", f"Ocurrió un error al instalar los paquetes:\n{e}")

def get_packet_category(packet):
    if packet.haslayer("TCP"):
        return "TCP"
    elif packet.haslayer("UDP"):
        return "UDP"
    elif packet.haslayer("ICMP"):
        return "ICMP"
    elif packet.haslayer("ARP"):
        return "ARP"
    else:
        return "Otros"

def analyze_packet(packet: Packet, output_widget=None, filter_var=None):
    category = get_packet_category(packet)
    summary = packet.summary()
    if output_widget:
        selected_filter = filter_var.get() if filter_var else "Todos"
        if selected_filter == "Todos" or selected_filter == category:
            tag = category
            output_widget.insert(tk.END, summary + "\n", tag)
            output_widget.see(tk.END)
    else:
        print(summary)

def live_capture(interface: str, count: int, output_widget, filter_var):
    try:
        sniff(iface=interface, prn=lambda pkt: analyze_packet(pkt, output_widget, filter_var), count=count)
    except Exception as e:
        messagebox.showerror("Error", f"Error en la captura en vivo:\n{e}")

def analyze_pcap(file_path: str, output_widget, filter_var):
    try:
        packets = rdpcap(file_path)
        for pkt in packets:
            analyze_packet(pkt, output_widget, filter_var)
    except Exception as e:
        messagebox.showerror("Error", f"Error al analizar el archivo PCAP:\n{e}")

def scan_network(interface, duration, output_widget, filter_var):
    output_widget.delete(1.0, tk.END)
    output_widget.insert(tk.END, f"Escaneando red en {interface.get()} durante {duration.get()} segundos...\n")
    output_widget.see(tk.END)
    try:
        packets = sniff(iface=interface.get(), timeout=duration.get())
        pcap_file = filedialog.asksaveasfilename(defaultextension=".pcap", filetypes=[("PCAP files", "*.pcap")])
        if pcap_file:
            wrpcap(pcap_file, packets)
            output_widget.insert(tk.END, f"Tráfico guardado en {pcap_file}\nAnalizando...\n")
            analyze_pcap(pcap_file, output_widget, filter_var)
        else:
            output_widget.insert(tk.END, "Guardado cancelado.\n")
    except Exception as e:
        messagebox.showerror("Error", f"Error al escanear la red:\n{e}")

def start_analysis(mode, interface, count, pcap_path, output_widget, filter_var):
    output_widget.delete(1.0, tk.END)
    if mode.get() == "live":
        if not interface.get():
            messagebox.showwarning("Falta interfaz", "Debes especificar la interfaz de red.")
            return
        output_widget.insert(tk.END, f"Iniciando captura en vivo en {interface.get()} ({count.get()} paquetes)...\n")
        root.after(100, lambda: live_capture(interface.get(), count.get(), output_widget, filter_var))
    elif mode.get() == "pcap":
        if not pcap_path.get():
            messagebox.showwarning("Falta archivo", "Debes seleccionar un archivo PCAP.")
            return
        output_widget.insert(tk.END, f"Analizando archivo PCAP: {pcap_path.get()}\n")
        root.after(100, lambda: analyze_pcap(pcap_path.get(), output_widget, filter_var))
    elif mode.get() == "scan":
        if not interface.get():
            messagebox.showwarning("Falta interfaz", "Debes especificar la interfaz de red.")
            return
        root.after(100, lambda: scan_network(interface, scan_duration, output_widget, filter_var))

def select_pcap_file(pcap_path_var):
    file_path = filedialog.askopenfilename(filetypes=[("PCAP files", "*.pcap *.cap")])
    if file_path:
        pcap_path_var.set(file_path)

# --- Interfaz gráfica ---
root = tk.Tk()
root.title("Analizador de Tráfico de Redes")
root.geometry("650x550")
root.resizable(False, False)

titulo = tk.Label(root, text="Analizador de Tráfico de Redes", font=("Arial", 16, "bold"))
titulo.pack(pady=10)

desc = tk.Label(root, text="Herramienta interactiva para analizar el tráfico de tu red.\nInstala los requisitos antes de iniciar.", justify="center")
desc.pack(pady=5)

btn_requisitos = tk.Button(root, text="Instalar Requisitos", width=20, command=install_packages)
btn_requisitos.pack(pady=10)

frame = tk.Frame(root)
frame.pack(pady=5)

mode = tk.StringVar(value="live")
interface = tk.StringVar()
count = tk.IntVar(value=10)
pcap_path = tk.StringVar()
scan_duration = tk.IntVar(value=10)

tk.Radiobutton(frame, text="Captura en vivo", variable=mode, value="live").grid(row=0, column=0, sticky="w")
tk.Radiobutton(frame, text="Analizar archivo PCAP", variable=mode, value="pcap").grid(row=0, column=1, sticky="w")
tk.Radiobutton(frame, text="Escanear Red (guardar y analizar)", variable=mode, value="scan").grid(row=0, column=2, sticky="w")

tk.Label(frame, text="Interfaz de red:").grid(row=1, column=0, sticky="e")
tk.Entry(frame, textvariable=interface, width=15).grid(row=1, column=1, sticky="w")

tk.Label(frame, text="Nº de paquetes:").grid(row=2, column=0, sticky="e")
tk.Entry(frame, textvariable=count, width=5).grid(row=2, column=1, sticky="w")

tk.Label(frame, text="Archivo PCAP:").grid(row=3, column=0, sticky="e")
tk.Entry(frame, textvariable=pcap_path, width=25).grid(row=3, column=1, sticky="w")
tk.Button(frame, text="Seleccionar...", command=lambda: select_pcap_file(pcap_path)).grid(row=3, column=2, padx=5)

tk.Label(frame, text="Duración escaneo (s):").grid(row=4, column=0, sticky="e")
tk.Entry(frame, textvariable=scan_duration, width=5).grid(row=4, column=1, sticky="w")

# Botón de análisis dentro del frame para que siempre sea visible
btn_analizar = tk.Button(frame, text="Iniciar Análisis", width=20,
    command=lambda: start_analysis(mode, interface, count, pcap_path, output, filter_var))
btn_analizar.grid(row=5, column=0, columnspan=3, pady=10)

info_text = (
    "Para capturar tráfico o escanear la red, debes especificar la interfaz de red.\n"
    "Ejemplos de nombres de interfaz:\n"
    "  - Windows: 'Ethernet', 'Wi-Fi', 'Ethernet 2', etc.\n"
    "  - Linux: 'eth0', 'wlan0', 'enp3s0', etc.\n"
    "Puedes ver las interfaces disponibles usando el comando:\n"
    "  - Windows: 'ipconfig'\n"
    "  - Linux/Mac: 'ifconfig' o 'ip addr'\n"
    "Asegúrate de tener permisos de administrador para capturar tráfico."
)
info_label = tk.Label(root, text=info_text, justify="left", fg="blue", font=("Arial", 9))
info_label.pack(pady=5)

# Filtro de paquetes
filter_var = tk.StringVar(value="Todos")
filter_options = ["Todos", "TCP", "UDP", "ICMP", "ARP", "Otros"]
filter_menu = tk.OptionMenu(root, filter_var, *filter_options)
filter_menu.pack(pady=2)

# Área de logs con colores
output = scrolledtext.ScrolledText(root, width=80, height=18)
output.pack(pady=10)
output.tag_config("TCP", foreground="blue")
output.tag_config("UDP", foreground="green")
output.tag_config("ICMP", foreground="purple")
output.tag_config("ARP", foreground="orange")
output.tag_config("Otros", foreground="gray")

root.mainloop()
