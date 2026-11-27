"""Local, human-reviewed collection of legitimate email training examples."""
import csv
import re
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from tkinter.scrolledtext import ScrolledText
from email import policy
from email.parser import BytesParser
from pathlib import Path
from bs4 import BeautifulSoup
import spacy

DATASET = Path(__file__).resolve().parents[1] / 'data/augmentation/raw/real_legitimate.csv'
FIELDS = ['body', 'label', 'category', 'source']
CATEGORIES = ('banking', 'security', 'order_confirmation', 'receipt', 'recording', 'onboarding', 'payment', 'authentication', 'subscription', 'delivery', 'university', 'newsletter')
BG = '#111827'


def normalize(text):
    return ' '.join(text.casefold().split())


def extract_body(path):
    with open(path, 'rb') as stream:
        msg = BytesParser(policy=policy.default).parse(stream)
    for kind in ('plain', 'html'):
        part = msg.get_body(preferencelist=(kind,))
        if part is None:
            continue
        content = part.get_content()
        if kind == 'html':
            soup = BeautifulSoup(content, 'html.parser')
            for element in soup(['script', 'style', 'head', 'noscript']):
                element.decompose()
            content = soup.get_text(separator='\n', strip=True)
        if content.strip():
            return content.strip()
    raise ValueError('No readable body')


def anonymize(text, nlp):
    patterns = [
        (r'(?:https?://|www\.)[^\s<>\"]+', '[URL]'),
        (r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b', '[EMAIL]'),
        (r'(?<!\w)(?:\+?1[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]?\d{3}[-.\s]?\d{4}(?!\w)', '[PHONE]'),
        (r'(?i)(account\s+ending\s+in\s*)\d{2,6}\b', r'\1[ACCOUNT]'),
        (r'(?i)((?:verification|security|authentication|access|one-time)\s+code\s*(?:is|:)?\s*)\d{4,8}\b', r'\1[CODE]'),
        (r'\$\s?\d[\d,]*(?:\.\d{2})?', '[AMOUNT]'),
        (r'\b\d{8,19}\b', '[NUMBER]'),
        (r'\b[A-Za-z]\d[A-Za-z]\s?\d[A-Za-z]\d\b', '[POSTAL_CODE]'),
    ]
    for pattern, replacement in patterns:
        text = re.sub(pattern, replacement, text)
    for entity in reversed(nlp(text).ents):
        if entity.label_ == 'PERSON':
            text = text[:entity.start_char] + '[NAME]' + text[entity.end_char:]
    return text


def existing_bodies(path):
    if not path.exists() or not path.stat().st_size:
        return set()
    with path.open(encoding='utf-8-sig', newline='') as stream:
        reader = csv.DictReader(stream)
        if reader.fieldnames != FIELDS:
            raise ValueError('Unexpected CSV header; existing dataset left unchanged.')
        return {normalize(row['body']) for row in reader}


def append_email(path, body, category):
    if not body.strip() or category not in CATEGORIES:
        raise ValueError('Invalid body or category')
    if normalize(body) in existing_bodies(path):
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    header = not path.exists() or not path.stat().st_size
    with path.open('a', encoding='utf-8', newline='') as stream:
        writer = csv.writer(stream)
        if header:
            writer.writerow(FIELDS)
        writer.writerow([body, 0, category, 'real_anonymized'])
    return True


class EmailImporter:
    def __init__(self, root):
        self.root = root
        self.nlp = spacy.load('en_core_web_sm')
        self.emails = []
        self.index = 0
        self.saved = self.skipped = self.duplicates = 0
        self.category = tk.StringVar(value=CATEGORIES[0])
        self.reviewed = tk.BooleanVar(value=False)
        self.review_snapshot = None
        root.title('Phishing Detector - Email Importer')
        root.geometry('1000x800')
        root.minsize(650, 520)
        root.configure(bg=BG)
        root.columnconfigure(0, weight=1)
        root.rowconfigure(3, weight=1)
        tk.Label(root, text='EMAIL DATASET IMPORTER', font=('Arial', 24, 'bold'), bg=BG, fg='white').grid(row=0, column=0, pady=(18, 4))
        tk.Label(root, text='Legitimate emails | Local training data collection', bg=BG, fg='#9CA3AF').grid(row=1, column=0, pady=(0, 12))
        toolbar = ttk.Frame(root, padding=8)
        toolbar.grid(row=2, column=0, sticky='ew', padx=20)
        ttk.Button(toolbar, text='Import Email Files', command=self.import_emails).pack(side='left')
        ttk.Label(toolbar, text='Category:').pack(side='left', padx=(15, 4))
        self.combo = ttk.Combobox(toolbar, textvariable=self.category, values=CATEGORIES, state='readonly', width=20)
        self.combo.pack(side='left')
        self.progress = ttk.Label(toolbar, text='Email: 0 of 0')
        self.progress.pack(side='right')
        self.editor = ScrolledText(root, wrap=tk.WORD, font=('Arial', 12), bg='#1F2937', fg='white', insertbackground='white', undo=True, height=8)
        self.editor.grid(row=3, column=0, sticky='nsew', padx=20, pady=10)
        self.editor.bind('<<Modified>>', self.modified)
        actions = ttk.Frame(root)
        actions.grid(row=4, column=0, sticky='ew', padx=20, pady=5)
        self.auto = ttk.Button(actions, text='Auto Anonymize', command=self.auto_anonymize)
        self.auto.pack(side='left', padx=4)
        self.restore = ttk.Button(actions, text='Restore Original', command=self.restore_original)
        self.restore.pack(side='left', padx=4)
        self.check = ttk.Checkbutton(root, text='I verified this email is legitimate and removed sensitive information', variable=self.reviewed, command=self.confirm_review)
        self.check.grid(row=5, column=0, pady=8)
        nav = ttk.Frame(root)
        nav.grid(row=6, column=0, pady=8)
        self.prev = ttk.Button(nav, text='Previous', command=lambda: self.move(-1))
        self.skip = ttk.Button(nav, text='Skip', command=self.skip_email)
        self.save = ttk.Button(nav, text='Save & Next', command=self.save_email)
        for button in (self.prev, self.skip, self.save):
            button.pack(side='left', padx=6)
        self.status = tk.Label(root, bg='#1F2937', fg='#34D399', pady=10)
        self.status.grid(row=7, column=0, sticky='ew')
        root.protocol('WM_DELETE_WINDOW', self.close)
        self.refresh()

    def text(self):
        return self.editor.get('1.0', 'end-1c')

    def reset_review(self):
        self.reviewed.set(False)
        self.review_snapshot = None

    def modified(self, event=None):
        if self.editor.edit_modified():
            self.reset_review()
            self.editor.edit_modified(False)

    def confirm_review(self):
        self.review_snapshot = self.text() if self.reviewed.get() else None

    def replace_text(self, text):
        self.editor.configure(state='normal')
        self.editor.delete('1.0', 'end')
        self.editor.insert('1.0', text)
        self.editor.edit_reset()
        self.editor.edit_modified(False)
        self.editor.see('1.0')
        self.reset_review()

    def pending(self):
        return any(e['state'] == 'pending' for e in self.emails)

    def import_emails(self):
        if self.pending() and not messagebox.askyesno('Replace batch', 'Discard the current unsaved batch?'):
            return
        paths = filedialog.askopenfilenames(parent=self.root, initialdir=str(Path.home() / 'Downloads'), filetypes=[('Email files', '*.eml')])
        if not paths:
            return
        batch, seen = [], set()
        failed = duplicates = 0
        for path in paths:
            try:
                body = extract_body(path)
                key = normalize(body)
                if key in seen:
                    duplicates += 1
                    continue
                seen.add(key)
                batch.append(dict(original=body, body=body, category=CATEGORIES[0], state='pending'))
            except Exception:
                failed += 1
        if not batch:
            messagebox.showwarning('Import', 'No readable unique emails imported.')
            return
        self.emails, self.index = batch, 0
        self.duplicates += duplicates
        self.display()
        messagebox.showinfo('Import complete', f'Imported: {len(batch)}\nFailed: {failed}\nBatch duplicates: {duplicates}')

    def display(self):
        item = self.emails[self.index]
        self.replace_text(item['body'])
        self.category.set(item['category'])
        self.refresh()

    def refresh(self):
        loaded = bool(self.emails)
        pending = loaded and self.emails[self.index]['state'] == 'pending'
        self.editor.configure(state='normal' if pending else 'disabled')
        self.combo.configure(state='readonly' if pending else 'disabled')
        for button in (self.auto, self.restore, self.check, self.save, self.skip):
            button.configure(state='normal' if pending else 'disabled')
        self.prev.configure(state='normal' if loaded and self.index > 0 else 'disabled')
        # Skip also serves as forward navigation on completed records.
        if loaded and not pending and self.index < len(self.emails)-1:
            self.skip.configure(state='normal', text='Next')
        else:
            self.skip.configure(text='Skip')
        self.progress.configure(text=f"Email: {self.index+1} of {len(self.emails)} ({self.emails[self.index]['state']})" if loaded else 'Email: 0 of 0')
        self.status.configure(text=f'Saved: {self.saved} | Skipped: {self.skipped} | Duplicates: {self.duplicates}')

    def preserve(self):
        item = self.emails[self.index]
        if item['state'] == 'pending':
            item.update(body=self.text(), category=self.category.get())

    def move(self, direction):
        target = self.index + direction
        if 0 <= target < len(self.emails):
            self.preserve()
            self.index = target
            self.display()

    def advance(self):
        if self.index < len(self.emails)-1:
            self.move(1)
        else:
            pending = next((i for i,e in enumerate(self.emails) if e['state']=='pending'), None)
            if pending is not None:
                self.index = pending
                self.display()
            else:
                self.refresh()
                messagebox.showinfo('Batch complete', 'All emails in this batch have been processed.')

    def skip_email(self):
        item = self.emails[self.index]
        if item['state'] == 'pending':
            self.preserve()
            item['state'] = 'skipped'
            self.skipped += 1
        self.advance()

    def auto_anonymize(self):
        try:
            self.replace_text(anonymize(self.text(), self.nlp))
        except Exception:
            messagebox.showerror('Anonymization failed', 'Please review and redact the text manually.')
            return
        messagebox.showinfo('Review required', 'Automatic masking is incomplete. Manually check names, addresses, identifiers and confidential details.')

    def restore_original(self):
        if messagebox.askyesno('Restore', 'Discard edits to this email?'):
            self.replace_text(self.emails[self.index]['original'])

    def save_email(self):
        body = self.text().strip()
        if not body or not self.reviewed.get() or self.review_snapshot != self.text():
            messagebox.showwarning('Review required', 'Review the current nonempty text and confirm privacy and legitimacy before saving.')
            return
        try:
            added = append_email(DATASET, body, self.category.get())
        except (OSError, ValueError, KeyError, csv.Error):
            messagebox.showerror('Save failed', 'Check the dataset path, permissions and CSV header. No successful save was recorded.')
            return
        self.preserve()
        item = self.emails[self.index]
        item['state'] = 'saved' if added else 'duplicate'
        if added:
            self.saved += 1
        else:
            self.duplicates += 1
            messagebox.showinfo('Duplicate', 'Normalized text already exists; no row added.')
        self.reset_review()
        self.advance()

    def close(self):
        if not self.pending() or messagebox.askyesno('Exit', 'Discard unsaved emails and exit?'):
            self.root.destroy()


if __name__ == '__main__':
    root = tk.Tk()
    try:
        app = EmailImporter(root)
    except OSError:
        messagebox.showerror('Setup error', 'Install the spaCy English model: python -m spacy download en_core_web_sm')
        root.destroy()
    else:
        root.mainloop()
