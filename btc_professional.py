import os
import sys
import time
import json
import secrets
import platform
import signal
import ctypes
from multiprocessing import Process, Value, cpu_count, Event, Manager, Array
from datetime import datetime

# --- VERIFICAÇÃO DE DEPENDÊNCIAS CRÍTICAS ---
try:
    from coincurve import PrivateKey
    BACKEND = "COINCURVE (C-BINDING / FAST)"
except ImportError:
    print("\n[ERRO] A biblioteca 'coincurve' é obrigatória para performance profissional.")
    print("Instale: pip install coincurve")
    sys.exit()

try:
    from colorama import Fore, Style, init
    init(autoreset=True)
except ImportError:
    class Fore: RED=GREEN=YELLOW=CYAN=MAGENTA=WHITE=RESET=""
    class Style: BRIGHT=DIM=NORMAL=""

# Tenta importar psutil para info de hardware, falha graciosamente se não existir
try:
    import psutil
    HAS_PSUTIL = True
except ImportError:
    HAS_PSUTIL = False

# --- CONSTANTES ---
FILE_DIR = os.path.dirname(os.path.abspath(__file__))
TARGET_FILE = os.path.join(FILE_DIR, "alvos.txt")
FOUND_FILE = os.path.join(FILE_DIR, "found_professional.txt")
CHECKPOINT_FILE = os.path.join(FILE_DIR, "checkpoint.json")
MAX_KEY_LIMIT = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

# --- DETECÇÃO DE HARDWARE ---
def detect_system_specs():
    print(f"{Fore.CYAN}[SYSTEM DIAGNOSTICS]..........................")
    
    # CPU Info
    uname = platform.uname()
    cpu_name = uname.processor
    logical_cores = os.cpu_count()
    
    # RAM Info
    ram_info = "N/A"
    if HAS_PSUTIL:
        mem = psutil.virtual_memory()
        ram_total = round(mem.total / (1024**3), 2)
        ram_info = f"{ram_total} GB"
    
    print(f"{Fore.WHITE}[*] OS      : {uname.system} {uname.release} ({uname.machine})")
    print(f"{Fore.WHITE}[*] CPU     : {cpu_name}")
    print(f"{Fore.WHITE}[*] CORES   : {logical_cores} Threads Disponíveis")
    print(f"{Fore.WHITE}[*] RAM     : {ram_info}")
    print(f"{Fore.CYAN}................................................")
    return logical_cores

# --- GERENCIAMENTO DE DADOS ---
class TargetDatabase:
    def __init__(self):
        self.addresses = set()
        self.pubkeys = set()
    
    def load(self):
        if not os.path.exists(TARGET_FILE):
            print(f"{Fore.RED}[!] ERRO: '{TARGET_FILE}' não encontrado.")
            return False
        
        print(f"{Fore.YELLOW}[*] Carregando banco de dados de alvos...")
        try:
            with open(TARGET_FILE, 'r') as f:
                for line in f:
                    line = line.strip()
                    if not line: continue
                    # Diferencia Endereços de PubKeys Hex
                    if line.startswith("1") or line.startswith("3") or line.startswith("bc1"):
                        self.addresses.add(line)
                    else:
                        self.pubkeys.add(line)
            
            print(f"{Fore.GREEN}[OK] Database Pronta: {len(self.addresses)} Endereços | {len(self.pubkeys)} PubKeys")
            return True
        except Exception as e:
            print(f"{Fore.RED}[!] Erro ao ler arquivo: {e}")
            return False

# --- WORKER DE MINERAÇÃO (CORE) ---
def worker_engine(start_base, multiplier, mode, target_addresses, target_pubkeys, counter, found_event, stop_event, stop_on_find, found_list, lock, shared_key_display, core_id):
    """
    Motor de Busca Profissional.
    Verifica OBRIGATORIAMENTE Compressed E Uncompressed.
    """
    import hashlib, base58
    
    # Otimização: Cache local de funções globais
    sha256 = hashlib.sha256
    new_ripemd160 = lambda: hashlib.new('ripemd160')
    b58encode = base58.b58encode_check
    PREFIX = b'\x00'
    
    current = start_base
    offset_count = 0
    
    while not stop_event.is_set():
        if stop_on_find and found_event.is_set(): 
            break

        # --- 1. Geração da Chave Privada ---
        if mode == "RANDOM":
            current = int.from_bytes(secrets.token_bytes(32), 'big')
        elif current > MAX_KEY_LIMIT:
            # Proteção de Overflow
            offset_count += 1
            current = start_base + (offset_count * 10000000)

        # Converte para bytes
        try:
            priv_bytes = current.to_bytes(32, 'big')
            pk = PrivateKey(priv_bytes)
        except:
            if mode != "RANDOM": current = 1
            continue

        # --- 2. Derivação COMPRESSED (Padrão Moderno) ---
        pub_comp_bytes = pk.public_key.format(compressed=True)
        
        # Check PubKey Compressed
        if target_pubkeys:
            if pub_comp_bytes.hex() in target_pubkeys:
                save_discovery(current, pub_comp_bytes.hex(), "PubKey (Compressed)", found_list, lock)
                if stop_on_find: found_event.set()

        # Check Address Compressed
        if target_addresses:
            h160 = new_ripemd160()
            h160.update(sha256(pub_comp_bytes).digest())
            addr_comp = b58encode(PREFIX + h160.digest()).decode()
            
            if addr_comp in target_addresses:
                save_discovery(current, addr_comp, "Address (Compressed)", found_list, lock)
                if stop_on_find: found_event.set()

        # --- 3. Derivação UNCOMPRESSED (Padrão Legacy) ---
        # ESSENCIAL: Muitos puzzles antigos usam isso. O programa anterior falhava aqui.
        pub_uncomp_bytes = pk.public_key.format(compressed=False)
        
        # Check PubKey Uncompressed
        if target_pubkeys:
            if pub_uncomp_bytes.hex() in target_pubkeys:
                save_discovery(current, pub_uncomp_bytes.hex(), "PubKey (Uncompressed)", found_list, lock)
                if stop_on_find: found_event.set()

        # Check Address Uncompressed
        if target_addresses:
            h160_u = new_ripemd160()
            h160_u.update(sha256(pub_uncomp_bytes).digest())
            addr_uncomp = b58encode(PREFIX + h160_u.digest()).decode()
            
            if addr_uncomp in target_addresses:
                save_discovery(current, addr_uncomp, "Address (Uncompressed)", found_list, lock)
                if stop_on_find: found_event.set()

        # --- 4. Movimento (Stride/Multiplicação) ---
        if mode == "GEOMETRIC":
            if multiplier > 1:
                current = current * multiplier
            else:
                current += 1
        elif mode == "LINEAR":
            current += multiplier # Multiplier aqui é o Stride Total

        # --- 5. Atualização de Status ---
        if current % 1000 == 0:
            with counter.get_lock(): counter.value += 1000
            
            # Apenas Thread 0 atualiza a visualização (evita glitch gráfico)
            if core_id == 0:
                try:
                    # Converte INT para HEX STRING limpa
                    hex_str = format(current, '064x')
                    shared_key_display.value = hex_str.encode('utf-8')
                except: pass

def save_discovery(private_int, public_data, type_found, found_list, lock):
    priv_hex = format(private_int, '064x')
    
    with lock:
        if priv_hex in found_list: return
        found_list.append(priv_hex)
    
    # Gera WIF para o usuário
    import hashlib, base58
    # Nota: WIF depende se é compressed ou uncompressed. 
    # Para simplificar o log, geramos o WIF compressed padrão, mas informamos o Hex bruto.
    extended = bytes.fromhex("80" + priv_hex + "01") # WIF Compressed suffix
    first = hashlib.sha256(extended).digest()
    chk = hashlib.sha256(first).digest()[:4]
    wif = base58.b58encode(extended + chk).decode()

    # Visual de Sucesso
    print(f"\n{Fore.MAGENTA}{Style.BRIGHT}" + "█"*70)
    print(f"      CRITICAL HIT: ALVO LOCALIZADO")
    print(f"{Fore.MAGENTA}{Style.BRIGHT}" + "█"*70)
    print(f"{Fore.WHITE}[+] TIPO: {type_found}")
    print(f"{Fore.WHITE}[+] ALVO: {Fore.CYAN}{public_data}")
    print(f"{Fore.WHITE}[+] HEX : {Fore.GREEN}{priv_hex}")
    print(f"{Fore.WHITE}[+] WIF : {Fore.YELLOW}{wif} (Compressed)")
    print(f"{Fore.WHITE}[+] DEC : {private_int}")
    print(f"{Fore.MAGENTA}" + "█"*70 + f"{Style.RESET_ALL}\n")

    with open(FOUND_FILE, "a") as f:
        f.write(f"[{datetime.now()}] TYPE: {type_found} | KEY: {priv_hex} | WIF: {wif}\n")

# --- ALGORITMO DE DISTRIBUIÇÃO (SMART SEEDS) ---
def get_smart_seeds(num_cores, multiplier):
    """Calcula inícios matematicamente perfeitos para evitar colisão de threads no modo Geométrico."""
    bases = []
    candidate = 1
    while len(bases) < num_cores:
        is_redundant = False
        for b in bases:
            if candidate % b == 0:
                # Verifica se são múltiplos da mesma base geométrica
                ratio = candidate // b
                temp = ratio
                while temp > 1 and temp % multiplier == 0:
                    temp //= multiplier
                if temp == 1:
                    is_redundant = True
                    break
        if not is_redundant:
            bases.append(candidate)
        candidate += 1
    return bases

# --- UTILS ---
def save_checkpoint(val):
    try:
        with open(CHECKPOINT_FILE, "w") as f:
            json.dump({"last": val, "time": str(datetime.now())}, f)
    except: pass

def load_checkpoint():
    if os.path.exists(CHECKPOINT_FILE):
        try:
            with open(CHECKPOINT_FILE, "r") as f: return int(json.load(f)["last"])
        except: pass
    return 1

# --- MAIN ---
def main():
    # Limpa tela e define título do terminal
    os.system('cls' if os.name == 'nt' else 'clear')
    if os.name == 'nt': os.system('title BTC PROFESSIONAL HUNTER')

    print(f"{Fore.MAGENTA}{Style.BRIGHT}")
    print(r"""
    ██████╗ ██████╗  ██████╗ ███████╗███████╗███████╗
    ██╔══██╗██╔══██╗██╔═══██╗██╔════╝██╔════╝██╔════╝
    ██████╔╝██████╔╝██║   ██║█████╗  █████╗  ███████╗
    ██╔═══╝ ██╔══██╗██║   ██║██╔══╝  ██╔══╝  ╚════██║
    ██║     ██║  ██║╚██████╔╝██║     ██║     ███████║
    ╚═╝     ╚═╝  ╚═╝ ╚═════╝ ╚═╝     ╚═╝     ╚══════╝
              ULTIMATE EDITION v4.0
    """)
    
    # 1. Detecção de Hardware
    logical_cores = detect_system_specs()
    print("-" * 60)

    # 2. Configuração de Memória
    manager = Manager()
    found_list = manager.list()
    lock = manager.Lock()
    shared_key_display = Array('c', 66) 
    shared_key_display.value = b"Inicializando..."

    # Eventos de Controle
    found_event = Event() # Se encontrou algo
    stop_event = Event()  # Para parar o programa (Ctrl+C)

    # 3. Carregar Alvos
    db = TargetDatabase()
    if not db.load():
        # Cria arquivo demo se não existir
        with open(TARGET_FILE, 'w') as f: 
            f.write("1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH\n") # Puzzle 1
            f.write("1Hz96kJKF2HLPGCfHzwnJPwsfJnjZVfXxF\n") # Uncompressed Example
        print(f"{Fore.YELLOW}[AVISO] Arquivo '{TARGET_FILE}' criado com exemplos. Edite e reinicie.")
        return

    # 4. Menu
    print(f"\n{Fore.MAGENTA}[MODO DE OPERAÇÃO]")
    print(f"{Fore.WHITE}1. {Fore.CYAN}GEOMÉTRICO {Fore.WHITE}(Multiplicação Exponencial - Sua Tabela)")
    print(f"{Fore.WHITE}2. {Fore.CYAN}SEQUENCIAL {Fore.WHITE}(Linear / Range Attack)")
    print(f"{Fore.WHITE}3. {Fore.CYAN}RANDOM {Fore.WHITE}(Aleatório)")
    
    try:
        choice = input(f"\n{Fore.GREEN}>> Selecione: ")
    except KeyboardInterrupt:
        sys.exit()

    start_num = 1
    mode = "LINEAR"
    multiplier = 1 

    if choice == "1":
        mode = "GEOMETRIC"
        print(f"\n{Fore.MAGENTA}[CONFIG GEOMÉTRICA]")
        try: 
            multiplier = int(input(f"{Fore.GREEN}>> Fator Multiplicador (ex: 2, 100): "))
            if multiplier < 2: multiplier = 2
        except: multiplier = 100
    
    elif choice == "2":
        mode = "LINEAR"
        print(f"\n{Fore.MAGENTA}[CONFIG SEQUENCIAL]")
        print("Digite o Bit Inicial (ex: 66) OU deixe vazio para usar Checkpoint.")
        bit_input = input(f"{Fore.GREEN}>> Bit Inicial: ")
        
        if bit_input.strip():
            try: start_num = 2 ** (int(bit_input) - 1)
            except: start_num = 1
        else:
            cp = load_checkpoint()
            if cp > 1:
                print(f"{Fore.YELLOW}[Checkpoint Detectado: {cp}]")
                if input("Retomar? (s/n): ").lower() == 's': start_num = cp

        try:
            stride_in = input(f"{Fore.GREEN}>> Pulo/Stride (Padrão 1): ")
            multiplier = int(stride_in) if stride_in else 1
        except: multiplier = 1

    elif choice == "3":
        mode = "RANDOM"
    
    # Configuração de Parada
    stop_on_find_input = input(f"\n{Fore.YELLOW}[?] Parar ao encontrar? (s/n): ")
    stop_on_find = stop_on_find_input.lower() == 's'

    # 5. Inicialização de Threads
    counter = Value('L', 0)
    processes = []
    
    print(f"\n{Fore.MAGENTA}[*] Iniciando {logical_cores} Workers Profissionais...")
    print(f"{Fore.WHITE}[INFO] Pressione CTRL+C para parar a qualquer momento.")

    # Definição de Seeds (Pontos de Partida)
    seeds = []
    if mode == "GEOMETRIC":
        seeds = get_smart_seeds(logical_cores, multiplier)
    else:
        for i in range(logical_cores):
            seeds.append(start_num + (i * multiplier))

    # Lançar Processos
    for i in range(logical_cores):
        # Stride Calculation
        real_multiplier = multiplier
        if mode == "LINEAR":
            real_multiplier = logical_cores * multiplier

        p = Process(target=worker_engine, args=(
            seeds[i], 
            real_multiplier, 
            mode, 
            db.addresses, 
            db.pubkeys, 
            counter, 
            found_event, 
            stop_event, # Passando o evento de parada
            stop_on_find, 
            found_list, 
            lock, 
            shared_key_display, 
            i
        ))
        p.daemon = True
        p.start()
        processes.append(p)

    # 6. Loop de Monitoramento (Main Thread)
    start_time = time.time()
    try:
        while True:
            # Verifica se CTRL+C foi acionado externamente ou evento de parada
            if stop_event.is_set():
                break

            if stop_on_find and found_event.is_set():
                time.sleep(1) # Delay para logs
                break
            
            time.sleep(0.2)
            elapsed = time.time() - start_time
            total = counter.value
            
            # Leitura segura do visualizador
            try:
                hex_view = shared_key_display.value.decode('utf-8')
            except: hex_view = "SYNC..."

            if elapsed > 0:
                hps = total / elapsed
                
                # Interface Limpa
                sys.stdout.write(
                    f"\r{Fore.MAGENTA}[RUNNING] "
                    f"{Fore.WHITE}Speed: {Fore.GREEN}{hps:,.0f} keys/s "
                    f"{Fore.WHITE}| Total: {total:,} "
                    f"{Fore.WHITE}| Mode: {Fore.CYAN}{mode} (x{multiplier})\n"
                    f"{Fore.YELLOW}>> KEY: {Fore.WHITE}{hex_view}\033[F"
                )
                sys.stdout.flush()
                
                # Auto-Save Checkpoint (Linear Only)
                if mode == "LINEAR" and int(elapsed) % 30 == 0:
                    current_est = start_num + (total * multiplier)
                    save_checkpoint(current_est)

    except KeyboardInterrupt:
        # Tratamento correto do CTRL+C
        print(f"\n\n{Fore.RED}[!] COMANDO DE PARADA RECEBIDO (CTRL+C).")
        print(f"{Fore.WHITE}[*] Encerrando processos, aguarde...")
        stop_event.set() # Avisa as threads para pararem
        
        # Salva progresso
        if mode == "LINEAR":
            current_est = start_num + (counter.value * multiplier)
            save_checkpoint(current_est)
            print(f"{Fore.GREEN}[OK] Checkpoint Salvo: {current_est}")

    finally:
        # Garante que todos os processos morram
        stop_event.set()
        for p in processes:
            p.join(timeout=1)
            if p.is_alive():
                p.terminate()
        print(f"{Fore.CYAN}[*] Sistema Desligado.")

if __name__ == "__main__":
    # Workaround para Windows Multiprocessing
    import multiprocessing
    multiprocessing.freeze_support()
    main()