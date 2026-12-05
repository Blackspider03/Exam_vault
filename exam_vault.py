import os, struct, secrets
from pathlib import Path
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, simpledialog
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.exceptions import InvalidTag
MAGIC=b'EXAM\x01'
ALLOWED={'.pdf','.png','.jpg','.jpeg'}
def key(password,salt):
    return Scrypt(salt=salt,length=32,n=2**17,r=8,p=1).derive(password.encode('utf-8'))
def encrypt(data,ext,password):
    salt,nonce=os.urandom(16),os.urandom(12)
    header=MAGIC+salt+nonce
    return header+AESGCM(key(password,salt)).encrypt(nonce,ext.encode('ascii').ljust(8,b'\0')+data,header)
def decrypt(blob,password):
    if len(blob)<49 or not blob.startswith(MAGIC): raise ValueError('Invalid exam file')
    header=blob[:33]; raw=AESGCM(key(password,header[5:21])).decrypt(header[21:33],blob[33:],header)
    ext=raw[:8].rstrip(b'\0').decode('ascii')
    if ext not in ALLOWED: raise ValueError('Unsupported file type')
    return raw[8:],ext

def run():
    root=tk.Tk(); root.title('Exam Vault'); root.geometry('520x340'); root.configure(bg='#102039')
    tk.Label(root,text='EXAM VAULT',font=('Segoe UI',26,'bold'),fg='white',bg='#102039').pack(pady=(30,8))
    tk.Label(root,text='Offline question paper protection',fg='#c9d9ee',bg='#102039',font=('Segoe UI',12)).pack(pady=8)
    def process(enc):
        src=filedialog.askopenfilename(filetypes=[('Exam papers','*.pdf *.png *.jpg *.jpeg')] if enc else [('Encrypted exam','*.exam')]);
        if not src:return
        try:
            p=Path(src)
            if enc and p.suffix.lower() not in ALLOWED:raise ValueError('Unsupported file type')
            if enc and p.stat().st_size>100*1024**2:raise ValueError('Maximum file size is 100 MB')
            if enc:
                password=simpledialog.askstring('Password','Enter a strong password (at least 16 characters):',show='*')
                if password is None:return
                if len(password)<16:raise ValueError('Use at least 16 characters')
                if password!=simpledialog.askstring('Confirm password','Repeat password:',show='*'):raise ValueError('Passwords do not match')
                data=encrypt(p.read_bytes(),p.suffix.lower(),password); ext='.exam'
            else:
                if p.stat().st_size>101*1024**2:raise ValueError('File too large')
                password=simpledialog.askstring('Authorization','Enter exam password:',show='*')
                if password is None:return
                data,ext=decrypt(p.read_bytes(),password)
            dst=filedialog.asksaveasfilename(defaultextension=ext,initialfile=('sealed-paper' if enc else 'unlocked-paper')+ext,filetypes=[('Output file','*'+ext)])
            if not dst:return
            with open(dst,'xb') as f:f.write(data)
            messagebox.showinfo('Success','File saved. Original file is unchanged.')
        except InvalidTag:messagebox.showerror('Access denied','Wrong password or modified file.')
        except Exception as e:messagebox.showerror('Error',str(e))
    ttk.Button(root,text='Encrypt PDF or image',command=lambda:process(True)).pack(ipadx=45,ipady=10,pady=10)
    ttk.Button(root,text='Decrypt .exam file',command=lambda:process(False)).pack(ipadx=45,ipady=10,pady=8)
    tk.Label(root,text='No password recovery. Share passwords separately.',bg='#102039',fg='#c9d9ee').pack(pady=12)
    root.mainloop()
if __name__=='__main__':run()
