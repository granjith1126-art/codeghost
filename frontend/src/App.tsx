import { BrowserRouter, Route, Routes } from 'react-router-dom'
import FunctionDetail from './pages/FunctionDetail'
import Landing from './pages/Landing'
import Overview from './pages/Overview'

export default function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route path="/" element={<Landing />} />
        <Route path="/scans/:id" element={<Overview />} />
        <Route path="/scans/:id/functions/:fid" element={<FunctionDetail />} />
        <Route path="*" element={<Landing />} />
      </Routes>
    </BrowserRouter>
  )
}
