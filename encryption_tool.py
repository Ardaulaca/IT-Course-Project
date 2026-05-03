import tkinter as tk
from tkinter import messagebox

# --- ENCRYPTION FUNCTIONS ---
def process_text(text, key, mode):
    result = ""
    if mode == 'decrypt':
        key = -key
    for char in text:
        if char.isalpha():
            ascii_offset = 65 if char.isupper() else 97
            shifted_char = chr((ord(char) - ascii_offset + key) % 26 + ascii_offset)
            result += shifted_char
        else:
            result += char
    return result

def atbash_cipher(text):
    result = ""
    for char in text:
        if char.isalpha():
            if char.isupper():
                result += chr(155 - ord(char))
            else:
                result += chr(219 - ord(char))
        else:
            result += char
    return result

def vigenere_cipher(text, key_word, mode):
    result = ""
    key_word = key_word.lower()
    key_index = 0
    key_length = len(key_word)
    if key_length == 0:
        return text

    for char in text:
        if char.isalpha():
            shift = ord(key_word[key_index]) - 97
            if mode == 'decrypt':
                shift = -shift
            ascii_offset = 65 if char.isupper() else 97
            shifted_char = chr((ord(char) - ascii_offset + shift) % 26 + ascii_offset)
            result += shifted_char
            key_index = (key_index + 1) % key_length
        else:
            result += char
    return result

def xor_cipher(text, key):
    result = ""
    for char in text:
        result += chr(ord(char) ^ key)
    return result

# --- GUI APPLICATION ---
def run_app():
    # Initialize the main window
    root = tk.Tk()
    root.title("Encryption & Decryption Hub")
    root.geometry("550x780") 
    root.resizable(False, False)

   
    cipher_method = tk.StringVar(value="1")
    operation_mode = tk.StringVar(value="encrypt")

    def perform_operation():
        text = text_input.get("1.0", tk.END).strip()
        if not text:
            messagebox.showwarning("Input Error", "Please enter some text to process.")
            return

        method = cipher_method.get()
        mode = operation_mode.get()
        key_str = key_input.get().strip()
        
        result_text = ""
        verification_text = ""
        
       
        reverse_mode = 'decrypt' if mode == 'encrypt' else 'encrypt'

        try:
            if method == "1": # Caesar Cipher
                if not key_str:
                    messagebox.showwarning("Key Error", "Caesar Cipher requires an integer key.")
                    return
                key = int(key_str)
                result_text = process_text(text, key, mode)
                verification_text = process_text(result_text, key, reverse_mode)
                
            elif method == "2": # Atbash Cipher
                result_text = atbash_cipher(text)
               
                verification_text = atbash_cipher(result_text)
                
            elif method == "3": # Vigenere Cipher
                if not key_str.isalpha():
                    messagebox.showwarning("Key Error", "Vigenere Cipher requires a text key (letters only).")
                    return
                result_text = vigenere_cipher(text, key_str, mode)
                verification_text = vigenere_cipher(result_text, key_str, reverse_mode)
                
            elif method == "4": # XOR Cipher
                if not key_str:
                    messagebox.showwarning("Key Error", "XOR Cipher requires an integer key.")
                    return
                key = int(key_str)
                result_text = xor_cipher(text, key)
                
                verification_text = xor_cipher(result_text, key)

            # Display Output
            text_output.config(state=tk.NORMAL)
            text_output.delete("1.0", tk.END)
            text_output.insert(tk.END, result_text)
            text_output.config(state=tk.DISABLED)

            # Display Verification (Reverse Operation)
            text_verification.config(state=tk.NORMAL)
            text_verification.delete("1.0", tk.END)
            text_verification.insert(tk.END, verification_text)
            text_verification.config(state=tk.DISABLED)

        except ValueError:
            messagebox.showerror("Key Error", "Invalid key format. Caesar and XOR require integer keys.")

    # --- UI LAYOUT ---
    
    # 1. Cipher Method Selection
    tk.Label(root, text="1. Select Cipher Method", font=("Arial", 11, "bold")).pack(pady=(10, 2))
    methods_frame = tk.Frame(root)
    methods_frame.pack()
    tk.Radiobutton(methods_frame, text="Caesar", variable=cipher_method, value="1").grid(row=0, column=0, padx=10)
    tk.Radiobutton(methods_frame, text="Atbash", variable=cipher_method, value="2").grid(row=0, column=1, padx=10)
    tk.Radiobutton(methods_frame, text="Vigenere", variable=cipher_method, value="3").grid(row=0, column=2, padx=10)
    tk.Radiobutton(methods_frame, text="XOR", variable=cipher_method, value="4").grid(row=0, column=3, padx=10)

    # 2. Operation Mode Selection
    tk.Label(root, text="2. Select Operation", font=("Arial", 11, "bold")).pack(pady=(10, 2))
    modes_frame = tk.Frame(root)
    modes_frame.pack()
    tk.Radiobutton(modes_frame, text="Encrypt", variable=operation_mode, value="encrypt").pack(side=tk.LEFT, padx=20)
    tk.Radiobutton(modes_frame, text="Decrypt", variable=operation_mode, value="decrypt").pack(side=tk.LEFT, padx=20)

    # 3. Input Text Area
    tk.Label(root, text="3. Input Text", font=("Arial", 11, "bold")).pack(pady=(10, 2))
    text_input = tk.Text(root, height=5, width=60)
    text_input.pack()

    # 4. Key Input Area
    tk.Label(root, text="4. Key (Leave empty if Atbash is selected)", font=("Arial", 11, "bold")).pack(pady=(10, 2))
    key_input = tk.Entry(root, width=60)
    key_input.pack()

    # 5. Process Button
    process_btn = tk.Button(root, text="PROCESS TEXT", font=("Arial", 12, "bold"), bg="#4CAF50", fg="white", width=20, command=perform_operation)
    process_btn.pack(pady=15)

    # 6. Output Text Area
    tk.Label(root, text="Process Result", font=("Arial", 11, "bold"), fg="blue").pack(pady=(2, 2))
    text_output = tk.Text(root, height=5, width=60, state=tk.DISABLED, bg="#e6f2ff")
    text_output.pack()

    # 7. Verification Text Area (New Section)
    tk.Label(root, text="Verification (Reverse Operation Result)", font=("Arial", 11, "bold"), fg="green").pack(pady=(10, 2))
    text_verification = tk.Text(root, height=5, width=60, state=tk.DISABLED, bg="#e6ffe6")
    text_verification.pack()

    
    root.mainloop()

if __name__ == "__main__":
    run_app()