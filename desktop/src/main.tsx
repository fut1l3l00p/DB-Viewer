import { createRoot } from 'react-dom/client';

import App from './App';
import { applyTheme, loadStoredTheme } from './theme';
import './theme.css';
import './styles.css';

applyTheme(loadStoredTheme());

const container = document.getElementById('root');

if (container) {
  createRoot(container).render(<App />);
}
