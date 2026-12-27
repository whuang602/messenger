import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { applyStoredAppearance } from './hooks/useAppearance'
import './index.css'
import App from './App.tsx'

applyStoredAppearance()

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
)
