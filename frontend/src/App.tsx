import { BrowserRouter, HashRouter, Route, Routes } from 'react-router-dom'
import { DEMO } from './api'
import FunctionDetail from './pages/FunctionDetail'
import History from './pages/History'
import Landing from './pages/Landing'
import Overview from './pages/Overview'

const Router = DEMO ? HashRouter : BrowserRouter

export default function App() {
  return (
    <Router>
      <Routes>
        <Route path="/" element={<Landing />} />
        <Route path="/scans/:id" element={<Overview />} />
        <Route path="/scans/:id/functions/:fid" element={<FunctionDetail />} />
        <Route path="/history" element={<History />} />
        <Route path="*" element={<Landing />} />
      </Routes>
    </Router>
  )
}
