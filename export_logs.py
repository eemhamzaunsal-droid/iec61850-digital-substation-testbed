import json
import datetime
import os

log_file = r"C:\Users\hamza\.gemini\antigravity-ide\brain\e88497f8-5b6f-402a-854e-cc7d3413dce6\.system_generated\logs\transcript.jsonl"
draft_dir = r"c:\Users\hamza\Downloads\test1\P1_docker\windows\Draft"

# Tarih etiketi olustur
today_str = datetime.datetime.now().strftime("%Y-%m-%d_%H-%M")
out_file = os.path.join(draft_dir, f"Sohbet_Gecmisi_{today_str}.md")

md_lines = [
    f"# Dijital Trafo Merkezi Projesi - Sohbet Geçmişi\n\n",
    f"**Tarih:** {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n",
    f"**Kapsam:** Sistemin kuruluşu, IEEE 14 Baralı sisteme geçiş, Pandapower entegrasyonu, Tek Hat Şemaları (SLD) ve SCADA tasarımı üzerine yapılan teknik diyaloglar.\n\n",
    "---\n\n"
]

if os.path.exists(log_file):
    with open(log_file, "r", encoding="utf-8") as f:
        for line in f:
            try:
                obj = json.loads(line)
                source = obj.get("source")
                content = obj.get("content")
                
                if not content or str(content).strip() == "":
                    continue
                    
                # Kullanıcı mesajları
                if source == "USER_EXPLICIT":
                    md_lines.append(f"### 👤 Kullanıcı\n\n{content}\n\n---\n\n")
                # Asistan (Model) mesajları
                elif source == "MODEL":
                    # Tool calistirma metinlerini temizle
                    if "CRITICAL INSTRUCTION" in content:
                        continue 
                    md_lines.append(f"### 🤖 Asistan\n\n{content}\n\n---\n\n")
            except Exception as e:
                pass

    with open(out_file, "w", encoding="utf-8") as f:
        f.writelines(md_lines)
    print(f"Log dosyasi basariyla kaydedildi: {out_file}")
else:
    print("Log dosyasi bulunamadi.")
