def test_import_app():
    import importlib
    app_module = importlib.import_module('app')
    assert hasattr(app_module, 'app')
