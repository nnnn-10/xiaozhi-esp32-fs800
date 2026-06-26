import subprocess, sys, io
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8')
subprocess.check_call([sys.executable, "-m", "pip", "install", "pdfplumber", "--quiet"])
import pdfplumber
pdf_path = r"c:\Users\DELL\Desktop\yuan1\xiaozhi-esp32-main\飞思创DTU_AT指令集_V1.2.2_20250510.pdf"
pdf = pdfplumber.open(pdf_path)
with open("pdf_text.txt", "w", encoding="utf-8") as f:
    f.write(f"Pages: {len(pdf.pages)}\n")
    for i, p in enumerate(pdf.pages):
        t = p.extract_text() or ""
        if t.strip():
            f.write(f"\n=== PAGE {i+1} ===\n")
            f.write(t)
            f.write("\n")
print("Done. Output written to pdf_text.txt")
