import tkinter as tk
from tkinter import messagebox, ttk
import itertools
from collections import defaultdict


class SDES:
    IP = [1, 5, 2, 0, 3, 7, 4, 6]
    FP = [3, 0, 2, 4, 6, 1, 7, 5]
    P10 = [2, 4, 1, 6, 3, 9, 0, 8, 7, 5]
    P8 = [5, 2, 6, 3, 7, 4, 9, 8]
    EP = [3, 0, 1, 2, 1, 2, 3, 0]
    P4 = [1, 3, 2, 0]
    SBOX1 = [[1, 0, 3, 2], [3, 2, 1, 0], [0, 2, 1, 3], [3, 1, 3, 2]]
    SBOX2 = [[0, 1, 2, 3], [2, 0, 1, 3], [3, 0, 1, 0], [2, 1, 0, 3]]

    def __init__(self, key):
        if isinstance(key, list):
            key = ''.join(map(str, key))
        if len(key) != 10 or not all(bit in "01" for bit in key):
            raise ValueError("密钥必须是10位二进制字符串")
        self.key = key
        self.subkeys = self.key_schedule()

    def permute(self, bits, table):
        return [bits[i] for i in table]

    def left_shift(self, bits, shifts):
        return bits[shifts:] + bits[:shifts]

    def key_schedule(self):
        key = self.permute(list(map(int, self.key)), self.P10)
        left, right = key[:5], key[5:]
        left, right = self.left_shift(left, 1), self.left_shift(right, 1)
        K1 = self.permute(left + right, self.P8)
        left, right = self.left_shift(left, 2), self.left_shift(right, 2)
        K2 = self.permute(left + right, self.P8)
        return [K1, K2]

    def fk(self, bits, subkey):
        left, right = bits[:4], bits[4:]
        expanded_right = self.permute(right, self.EP)
        xor_result = [a ^ b for a, b in zip(expanded_right, subkey)]
        sbox_output = self.sbox(xor_result[:4], self.SBOX1) + self.sbox(xor_result[4:], self.SBOX2)
        p4_bits = self.permute(sbox_output, self.P4)
        return [a ^ b for a, b in zip(left, p4_bits)] + right

    def sbox(self, bits, sbox):
        row = (bits[0] << 1) + bits[3]
        col = (bits[1] << 1) + bits[2]
        value = sbox[row][col]
        return [int(x) for x in f"{value:02b}"]

    def encrypt(self, plaintext):
        bits = self.permute(plaintext, self.IP)
        bits = self.fk(bits, self.subkeys[0])
        bits = bits[4:] + bits[:4]
        bits = self.fk(bits, self.subkeys[1])
        return self.permute(bits, self.FP)

    def decrypt(self, ciphertext):
        bits = self.permute(ciphertext, self.IP)
        bits = self.fk(bits, self.subkeys[1])
        bits = bits[4:] + bits[:4]
        bits = self.fk(bits, self.subkeys[0])
        return self.permute(bits, self.FP)

    @staticmethod
    def string_to_binary(text):
        return [int(bit) for char in text for bit in f"{ord(char):08b}"]

    @staticmethod
    def binary_to_string(binary):
        # 确保二进制长度是8的倍数
        if len(binary) % 8 != 0:
            binary = binary[:len(binary) - (len(binary) % 8)]
        chars = (binary[i:i + 8] for i in range(0, len(binary), 8))
        return ''.join(chr(int(''.join(map(str, char)), 2)) for char in chars)

    @staticmethod
    def brute_force(plaintext, ciphertext, progress_callback=None):
        """暴力破解S-DES密钥"""
        possible_keys = []
        plain_binary = SDES.string_to_binary(plaintext)

        # 生成所有可能的10位二进制密钥
        total_keys = 1024
        for i, bits in enumerate(itertools.product('01', repeat=10)):
            key = ''.join(bits)

            # 更新进度
            if progress_callback and i % 10 == 0:
                progress_callback(int((i / total_keys) * 100))

            try:
                sdes = SDES(key)
                # 加密明文并检查是否与密文匹配
                encrypted = []
                for j in range(0, len(plain_binary), 8):
                    block = plain_binary[j:j + 8]
                    if len(block) < 8:
                        block += [0] * (8 - len(block))
                    encrypted.extend(sdes.encrypt(block))

                encrypted_text = SDES.binary_to_string(encrypted)
                if encrypted_text == ciphertext:
                    possible_keys.append(key)
            except:
                continue

        if progress_callback:
            progress_callback(100)

        return possible_keys

    @staticmethod
    def analyze_key_equivalence(test_plaintext, progress_callback=None):
        """分析密钥等价性：不同密钥是否对同一明文产生相同密文"""
        # 建立密文到密钥的映射
        ciphertext_to_keys = defaultdict(list)
        plain_binary = SDES.string_to_binary(test_plaintext)
        total_keys = 1024

        for i, bits in enumerate(itertools.product('01', repeat=10)):
            key = ''.join(bits)

            # 更新进度
            if progress_callback and i % 10 == 0:
                progress_callback(int((i / total_keys) * 100))

            try:
                sdes = SDES(key)
                encrypted = []
                for j in range(0, len(plain_binary), 8):
                    block = plain_binary[j:j + 8]
                    if len(block) < 8:
                        block += [0] * (8 - len(block))
                    encrypted.extend(sdes.encrypt(block))

                encrypted_text = SDES.binary_to_string(encrypted)
                ciphertext_to_keys[encrypted_text].append(key)
            except:
                continue

        if progress_callback:
            progress_callback(100)

        # 筛选出有多个密钥对应同一密文的情况
        equivalence_groups = {}
        for ciphertext, keys in ciphertext_to_keys.items():
            if len(keys) > 1:
                equivalence_groups[ciphertext] = keys

        return equivalence_groups

    @staticmethod
    def test_key_pair_equivalence(key1, key2, test_plaintexts=None):
        """测试两个密钥是否等价（对相同明文产生相同密文）"""
        if test_plaintexts is None:
            # 使用一些测试明文
            test_plaintexts = ["A", "Test", "Hello World!", "1234567890", ""]

        try:
            sdes1 = SDES(key1)
            sdes2 = SDES(key2)

            for plaintext in test_plaintexts:
                plain_binary = SDES.string_to_binary(plaintext)

                # 使用key1加密
                encrypted1 = []
                for j in range(0, len(plain_binary), 8):
                    block = plain_binary[j:j + 8]
                    if len(block) < 8:
                        block += [0] * (8 - len(block))
                    encrypted1.extend(sdes1.encrypt(block))
                ciphertext1 = SDES.binary_to_string(encrypted1)

                # 使用key2加密
                encrypted2 = []
                for j in range(0, len(plain_binary), 8):
                    block = plain_binary[j:j + 8]
                    if len(block) < 8:
                        block += [0] * (8 - len(block))
                    encrypted2.extend(sdes2.encrypt(block))
                ciphertext2 = SDES.binary_to_string(encrypted2)

                if ciphertext1 != ciphertext2:
                    return False, plaintext, ciphertext1, ciphertext2

            # 所有测试明文都产生相同密文
            return True, None, None, None
        except Exception as e:
            return False, str(e), None, None


# GUI 界面实现
class SDESApp:
    def __init__(self, root):
        self.root = root
        self.root.title("S-DES 加密 / 解密 / 暴力破解 / 密钥分析")
        self.root.geometry("800x600")

        # 创建标签页
        self.tab_control = ttk.Notebook(root)

        # 加密解密标签页
        self.tab_crypto = ttk.Frame(self.tab_control)
        self.tab_control.add(self.tab_crypto, text="加密/解密")

        # 暴力破解标签页
        self.tab_brute = ttk.Frame(self.tab_control)
        self.tab_control.add(self.tab_brute, text="暴力破解")

        # 密钥分析标签页（第五关）
        self.tab_analysis = ttk.Frame(self.tab_control)
        self.tab_control.add(self.tab_analysis, text="密钥等价性分析")

        self.tab_control.pack(expand=1, fill="both")

        # 初始化各标签页
        self.init_crypto_tab()
        self.init_brute_tab()
        self.init_analysis_tab()

    def init_crypto_tab(self):
        # 输入框
        tk.Label(self.tab_crypto, text="密钥 (10位二进制):").grid(row=0, column=0, pady=10, padx=10, sticky="w")
        self.key_entry = tk.Entry(self.tab_crypto, width=30)
        self.key_entry.grid(row=0, column=1, pady=10, padx=10)

        tk.Label(self.tab_crypto, text="明文:").grid(row=1, column=0, pady=10, padx=10, sticky="w")
        self.plaintext_entry = tk.Entry(self.tab_crypto, width=30)
        self.plaintext_entry.grid(row=1, column=1, pady=10, padx=10)

        # 按钮
        self.encrypt_button = tk.Button(self.tab_crypto, text="加密", command=self.encrypt)
        self.encrypt_button.grid(row=2, column=0, pady=10, padx=10)

        self.decrypt_button = tk.Button(self.tab_crypto, text="解密", command=self.decrypt)
        self.decrypt_button.grid(row=2, column=1, pady=10, padx=10)

        # 输出框
        tk.Label(self.tab_crypto, text="密文 / 解密结果:").grid(row=3, column=0, pady=10, padx=10, sticky="w")
        self.result_entry = tk.Entry(self.tab_crypto, width=30)
        self.result_entry.grid(row=3, column=1, pady=10, padx=10)

        # 二进制显示区域
        tk.Label(self.tab_crypto, text="二进制表示:").grid(row=4, column=0, pady=10, padx=10, sticky="nw")
        self.binary_text = tk.Text(self.tab_crypto, width=40, height=5)
        self.binary_text.grid(row=4, column=1, pady=10, padx=10)

    def init_brute_tab(self):
        # 已知明文输入
        tk.Label(self.tab_brute, text="已知明文:").grid(row=0, column=0, pady=10, padx=10, sticky="w")
        self.known_plaintext = tk.Entry(self.tab_brute, width=30)
        self.known_plaintext.grid(row=0, column=1, pady=10, padx=10)

        # 对应密文输入
        tk.Label(self.tab_brute, text="对应密文:").grid(row=1, column=0, pady=10, padx=10, sticky="w")
        self.known_ciphertext = tk.Entry(self.tab_brute, width=30)
        self.known_ciphertext.grid(row=1, column=1, pady=10, padx=10)

        # 破解按钮
        self.brute_button = tk.Button(self.tab_brute, text="开始暴力破解", command=self.start_brute_force)
        self.brute_button.grid(row=2, column=0, columnspan=2, pady=10)

        # 进度条
        self.progress_var = tk.DoubleVar()
        self.progress_bar = ttk.Progressbar(self.tab_brute, variable=self.progress_var, maximum=100)
        self.progress_bar.grid(row=3, column=0, columnspan=2, pady=10, padx=10, sticky="ew")

        # 结果显示
        tk.Label(self.tab_brute, text="找到的密钥:").grid(row=4, column=0, pady=10, padx=10, sticky="nw")
        self.found_keys = tk.Text(self.tab_brute, width=40, height=10)
        self.found_keys.grid(row=4, column=1, pady=10, padx=10)

        # 复制到分析按钮
        self.copy_to_analysis_btn = tk.Button(self.tab_brute, text="复制到密钥分析",
                                              command=self.copy_keys_to_analysis)
        self.copy_to_analysis_btn.grid(row=5, column=0, columnspan=2, pady=5)

    def init_analysis_tab(self):
        # 测试明文输入
        tk.Label(self.tab_analysis, text="测试明文:").grid(row=0, column=0, pady=10, padx=10, sticky="w")
        self.analysis_plaintext = tk.Entry(self.tab_analysis, width=30)
        self.analysis_plaintext.grid(row=0, column=1, pady=10, padx=10)
        self.analysis_plaintext.insert(0, "Test message")  # 默认测试文本

        # 分析按钮
        self.analyze_button = tk.Button(self.tab_analysis, text="分析密钥等价性",
                                        command=self.start_key_analysis)
        self.analyze_button.grid(row=1, column=0, columnspan=2, pady=10)

        # 进度条
        self.analysis_progress_var = tk.DoubleVar()
        self.analysis_progress_bar = ttk.Progressbar(self.tab_analysis,
                                                     variable=self.analysis_progress_var,
                                                     maximum=100)
        self.analysis_progress_bar.grid(row=2, column=0, columnspan=2, pady=10, padx=10, sticky="ew")

        # 密钥对测试区域
        tk.Label(self.tab_analysis, text="密钥1:").grid(row=3, column=0, pady=5, padx=10, sticky="w")
        self.key1_entry = tk.Entry(self.tab_analysis, width=30)
        self.key1_entry.grid(row=3, column=1, pady=5, padx=10)

        tk.Label(self.tab_analysis, text="密钥2:").grid(row=4, column=0, pady=5, padx=10, sticky="w")
        self.key2_entry = tk.Entry(self.tab_analysis, width=30)
        self.key2_entry.grid(row=4, column=1, pady=5, padx=10)

        self.test_pair_btn = tk.Button(self.tab_analysis, text="测试密钥对等价性",
                                       command=self.test_key_pair)
        self.test_pair_btn.grid(row=5, column=0, columnspan=2, pady=10)

        # 分析结果显示
        tk.Label(self.tab_analysis, text="密钥等价性分析结果:").grid(row=6, column=0, pady=10, padx=10, sticky="nw")
        self.analysis_results = tk.Text(self.tab_analysis, width=50, height=12)
        self.analysis_results.grid(row=6, column=1, pady=10, padx=10)

    def update_binary_display(self, text):
        """更新二进制显示区域"""
        self.binary_text.delete(1.0, tk.END)
        if text:
            binary = SDES.string_to_binary(text)
            self.binary_text.insert(tk.END, ' '.join(map(str, binary)))

    def encrypt(self):
        key = self.key_entry.get()
        plaintext = self.plaintext_entry.get()
        try:
            sdes = SDES(key)
            binary_plaintext = SDES.string_to_binary(plaintext)
            binary_ciphertext = []
            for i in range(0, len(binary_plaintext), 8):
                block = binary_plaintext[i:i + 8]
                if len(block) < 8:
                    block += [0] * (8 - len(block))
                binary_ciphertext.extend(sdes.encrypt(block))
            ciphertext = SDES.binary_to_string(binary_ciphertext)
            self.result_entry.delete(0, tk.END)
            self.result_entry.insert(0, ciphertext)
            self.update_binary_display(ciphertext)
        except Exception as e:
            messagebox.showerror("错误", str(e))

    def decrypt(self):
        key = self.key_entry.get()
        ciphertext = self.result_entry.get() or self.plaintext_entry.get()
        try:
            sdes = SDES(key)
            binary_ciphertext = SDES.string_to_binary(ciphertext)
            binary_plaintext = []
            for i in range(0, len(binary_ciphertext), 8):
                block = binary_ciphertext[i:i + 8]
                if len(block) < 8:
                    block += [0] * (8 - len(block))
                binary_plaintext.extend(sdes.decrypt(block))
            plaintext = SDES.binary_to_string(binary_plaintext)
            self.result_entry.delete(0, tk.END)
            self.result_entry.insert(0, plaintext)
            self.update_binary_display(plaintext)
        except Exception as e:
            messagebox.showerror("错误", str(e))

    def update_progress(self, value):
        """更新进度条"""
        self.progress_var.set(value)
        self.root.update_idletasks()

    def start_brute_force(self):
        """开始暴力破解过程"""
        plaintext = self.known_plaintext.get()
        ciphertext = self.known_ciphertext.get()

        if not plaintext or not ciphertext:
            messagebox.showwarning("警告", "请输入已知明文和对应密文")
            return

        # 清空之前的结果
        self.found_keys.delete(1.0, tk.END)
        self.progress_var.set(0)

        # 在新线程中执行暴力破解
        import threading
        def brute_force_task():
            keys = SDES.brute_force(plaintext, ciphertext, self.update_progress)

            # 在主线程中更新UI
            def update_results():
                if keys:
                    self.found_keys.insert(tk.END, "找到以下可能的密钥：\n")
                    for i, key in enumerate(keys, 1):
                        self.found_keys.insert(tk.END, f"{i}. {key}\n")
                else:
                    self.found_keys.insert(tk.END, "未找到匹配的密钥")

            self.root.after(0, update_results)

        # 启动暴力破解线程
        thread = threading.Thread(target=brute_force_task)
        thread.daemon = True
        thread.start()

    def copy_keys_to_analysis(self):
        """将暴力破解找到的密钥复制到分析标签页"""
        keys_text = self.found_keys.get(1.0, tk.END).strip()
        if not keys_text:
            messagebox.showinfo("提示", "没有找到可复制的密钥")
            return

        # 提取密钥
        keys = []
        for line in keys_text.split('\n'):
            if '.' in line:
                key = line.split('.')[1].strip()
                if len(key) == 10 and all(c in '01' for c in key):
                    keys.append(key)

        # 填充到密钥输入框
        if len(keys) >= 1:
            self.key1_entry.delete(0, tk.END)
            self.key1_entry.insert(0, keys[0])
        if len(keys) >= 2:
            self.key2_entry.delete(0, tk.END)
            self.key2_entry.insert(0, keys[1])

    def update_analysis_progress(self, value):
        """更新分析进度条"""
        self.analysis_progress_var.set(value)
        self.root.update_idletasks()

    def start_key_analysis(self):
        """开始密钥等价性分析"""
        plaintext = self.analysis_plaintext.get()
        if not plaintext:
            messagebox.showwarning("警告", "请输入测试明文")
            return

        # 清空之前的结果
        self.analysis_results.delete(1.0, tk.END)
        self.analysis_progress_var.set(0)

        # 在新线程中执行分析
        import threading
        def analysis_task():
            equivalence_groups = SDES.analyze_key_equivalence(plaintext, self.update_analysis_progress)

            # 在主线程中更新UI
            def update_analysis_results():
                if equivalence_groups:
                    self.analysis_results.insert(tk.END, "找到以下密钥等价组（不同密钥加密同一明文得到相同密文）：\n\n")
                    for i, (ciphertext, keys) in enumerate(equivalence_groups.items(), 1):
                        self.analysis_results.insert(tk.END, f"组 {i}:\n")
                        self.analysis_results.insert(tk.END, f"密文: {ciphertext}\n")
                        self.analysis_results.insert(tk.END, f"密钥数量: {len(keys)}\n")
                        self.analysis_results.insert(tk.END, f"密钥列表: {', '.join(keys)}\n\n")

                    self.analysis_results.insert(tk.END,
                                                 "结论：S-DES存在密钥等价现象，不同密钥可能对同一明文产生相同密文。")
                else:
                    self.analysis_results.insert(tk.END, "未发现密钥等价现象。所有密钥对该明文产生了唯一的密文。")

            self.root.after(0, update_analysis_results)

        # 启动分析线程
        thread = threading.Thread(target=analysis_task)
        thread.daemon = True
        thread.start()

    def test_key_pair(self):
        """测试两个密钥是否等价"""
        key1 = self.key1_entry.get()
        key2 = self.key2_entry.get()

        if not key1 or not key2:
            messagebox.showwarning("警告", "请输入两个要测试的密钥")
            return

        if len(key1) != 10 or not all(c in '01' for c in key1):
            messagebox.showerror("错误", "密钥1必须是10位二进制字符串")
            return

        if len(key2) != 10 or not all(c in '01' for c in key2):
            messagebox.showerror("错误", "密钥2必须是10位二进制字符串")
            return

        # 使用当前分析明文进行测试，如果为空则使用默认值
        test_texts = [self.analysis_plaintext.get() or "Test message"]
        # 添加一些额外测试文本
        test_texts.extend(["A", "123", "Hello", ""])

        # 执行测试
        result, plaintext, c1, c2 = SDES.test_key_pair_equivalence(key1, key2, test_texts)

        # 显示结果
        self.analysis_results.delete(1.0, tk.END)
        if result:
            self.analysis_results.insert(tk.END, f"密钥对 {key1} 和 {key2} 是等价的！\n")
            self.analysis_results.insert(tk.END, "它们对所有测试明文都产生相同的密文。")
        else:
            if isinstance(plaintext, str) and "错误" in plaintext.lower():
                self.analysis_results.insert(tk.END, f"测试过程中发生错误：{plaintext}")
            else:
                self.analysis_results.insert(tk.END, f"密钥对 {key1} 和 {key2} 不是等价的。\n")
                self.analysis_results.insert(tk.END, f"在明文 '{plaintext}' 上产生了不同的密文：\n")
                self.analysis_results.insert(tk.END, f"密钥1产生: {c1}\n")
                self.analysis_results.insert(tk.END, f"密钥2产生: {c2}")


if __name__ == "__main__":
    root = tk.Tk()
    app = SDESApp(root)
    root.mainloop()
