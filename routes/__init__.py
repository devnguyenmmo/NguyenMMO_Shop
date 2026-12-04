# Routes package
from .auth import auth_bp
from .main import main_bp
from .products import products_bp
from .admin import admin_bp
from .orders import orders_bp
from .api_docs import api_docs_bp
from .wallet import wallet_bp
from .tools import tools_bp

__all__ = ['auth_bp', 'main_bp', 'products_bp', 'admin_bp', 'orders_bp', 'api_docs_bp', 'wallet_bp', 'tools_bp']
