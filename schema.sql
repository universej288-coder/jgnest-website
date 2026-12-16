CREATE TABLE IF NOT EXISTS products (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  description TEXT DEFAULT '',
  price TEXT DEFAULT '',
  image TEXT DEFAULT 'assets/silver-fluorite-locket.jpg',
  whatsapp_number TEXT DEFAULT '9395928830',
  active INTEGER DEFAULT 1,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS certificates (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  serial TEXT NOT NULL UNIQUE,
  product_id INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'available',
  customer_name TEXT DEFAULT '',
  issued_at TEXT DEFAULT '',
  created_at TEXT DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY(product_id) REFERENCES products(id)
);
CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
INSERT OR IGNORE INTO products (id,name,description,price,image,whatsapp_number,active)
VALUES (1,'Silver Fluorite Locket','JGNEST Silver Fluorite Locket. Product authenticity certificate issued by JGNEST.','', 'assets/silver-fluorite-locket.jpg','9395928830',1);
INSERT OR IGNORE INTO settings(key,value) VALUES ('next_serial','1001');
