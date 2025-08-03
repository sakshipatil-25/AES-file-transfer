import tkinter as tk
from tkinter import filedialog, messagebox
import subprocess
import socket
from scapy.all import sniff

# Functions for encryption, decryption, and file transfer
def encrypt_file(input_file, output_file, password):
    print(f"Encrypting file: {input_file}")
    try:
        openssl_path = r'C:\Program Files\OpenSSL-Win64\bin\openssl.exe'
        subprocess.run([openssl_path, 'enc', '-aes-256-cbc', '-salt', '-in', input_file, '-out', output_file, '-pass', f'pass:{password}'], check=True)
        messagebox.showinfo("Success", f"File '{input_file}' encrypted successfully!")
    except subprocess.CalledProcessError as e:
        messagebox.showerror("Error", f"Error during encryption: {e}")
    except Exception as e:
        messagebox.showerror("Error", f"Unexpected error: {e}")

def decrypt_file(input_file, output_file, password):
    print(f"Decrypting file: {input_file}")
    try:
        openssl_path = r'C:\Program Files\OpenSSL-Win64\bin\openssl.exe'
        subprocess.run([openssl_path, 'enc', '-d', '-aes-256-cbc', '-in', input_file, '-out', output_file, '-pass', f'pass:{password}'], check=True)
        messagebox.showinfo("Success", f"File '{input_file}' decrypted successfully!")
    except subprocess.CalledProcessError as e:
        messagebox.showerror("Error", f"Error during decryption: {e}")
    except Exception as e:
        messagebox.showerror("Error", f"Unexpected error: {e}")

def send_file(server_ip, port, input_file):
    try:
        client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        client_socket.connect((server_ip, port))
        with open(input_file, 'rb') as f:
            while (data := f.read(1024)):
                client_socket.sendall(data)
        client_socket.close()
        messagebox.showinfo("Success", "File sent successfully!")
    except Exception as e:
        messagebox.showerror("Error", f"Error during file transfer: {e}")

def receive_file(server_ip, port, output_file):
    try:
        server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server_socket.bind((server_ip, port))
        server_socket.listen(1)
        client_socket, addr = server_socket.accept()
        with open(output_file, 'wb') as f:
            while (data := client_socket.recv(1024)):
                if not data:
                    break
                f.write(data)
        client_socket.close()
        server_socket.close()
        messagebox.showinfo("Success", "File received successfully!")
    except Exception as e:
        messagebox.showerror("Error", f"Error during file reception: {e}")

def browse_file(entry_field):
    filename = filedialog.askopenfilename()
    entry_field.delete(0, tk.END)
    entry_field.insert(0, filename)

# Network Intrusion Detection
def check_intrusion(packet):
    # Basic check for TCP SYN packets as a sign of potential intrusion
    if packet.haslayer('TCP') and packet['TCP'].flags == 'S':
        print(f"Potential intrusion detected: {packet.summary()}")

def start_sniffing():
    print("Starting network sniffing...")
    sniff(prn=check_intrusion, store=0)

root = tk.Tk()
root.title("Secure File Transfer")

# Encrypt Section
tk.Label(root, text="Encrypt a File").grid(row=0, column=0, padx=10, pady=10)
encrypt_input = tk.Entry(root, width=50)
encrypt_input.grid(row=0, column=1)
tk.Button(root, text="Browse", command=lambda: browse_file(encrypt_input)).grid(row=0, column=2)
encrypt_password = tk.Entry(root, show="*", width=20)
encrypt_password.grid(row=1, column=1)
tk.Label(root, text="Password:").grid(row=1, column=0)
tk.Button(root, text="Encrypt", command=lambda: encrypt_file(encrypt_input.get(), encrypt_input.get() + '.enc', encrypt_password.get())).grid(row=1, column=2)

# Decrypt Section
tk.Label(root, text="Decrypt a File").grid(row=2, column=0, padx=10, pady=10)
decrypt_input = tk.Entry(root, width=50)
decrypt_input.grid(row=2, column=1)
tk.Button(root, text="Browse", command=lambda: browse_file(decrypt_input)).grid(row=2, column=2)
decrypt_password = tk.Entry(root, show="*", width=20)
decrypt_password.grid(row=3, column=1)
tk.Label(root, text="Password:").grid(row=3, column=0)
tk.Button(root, text="Decrypt", command=lambda: decrypt_file(decrypt_input.get(), decrypt_input.get().replace('.enc', '_decrypted'), decrypt_password.get())).grid(row=3, column=2)

# File Transfer Section
tk.Label(root, text="Send File").grid(row=4, column=0, padx=10, pady=10)
send_input = tk.Entry(root, width=50)
send_input.grid(row=4, column=1)
tk.Button(root, text="Browse", command=lambda: browse_file(send_input)).grid(row=4, column=2)
server_ip = tk.Entry(root, width=20)
server_ip.grid(row=5, column=1)
tk.Label(root, text="Server IP:").grid(row=5, column=0)
tk.Button(root, text="Send", command=lambda: send_file(server_ip.get(), 8080, send_input.get())).grid(row=5, column=2)

# Receive Section
tk.Label(root, text="Receive File").grid(row=6, column=0, padx=10, pady=10)
receive_output = tk.Entry(root, width=50)
receive_output.grid(row=6, column=1)
tk.Button(root, text="Save As", command=lambda: browse_file(receive_output)).grid(row=6, column=2)
tk.Button(root, text="Receive", command=lambda: receive_file(server_ip.get(), 8080, receive_output.get())).grid(row=7, column=1)

# Start sniffing button
tk.Button(root, text="Start Sniffing", command=start_sniffing).grid(row=8, column=1, pady=10)

root.mainloop()
