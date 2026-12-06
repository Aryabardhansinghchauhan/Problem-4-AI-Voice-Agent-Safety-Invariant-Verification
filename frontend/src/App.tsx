import React from 'react';
import { BrowserRouter, Route, Routes } from 'react-router-dom';
import { AppProvider } from './app/AppContext';
import { Layout } from './components/Layout';
import { AnalyticsPage } from './features/analytics/AnalyticsPage';
import { AuditPage } from './features/audit/AuditPage';
import { CallDetailPage } from './features/calls/CallDetailPage';
import { CallsPage } from './features/calls/CallsPage';
import { CommandCenterPage } from './features/command-center/CommandCenterPage';
import { IncidentsPage } from './features/incidents/IncidentsPage';
import { PoliciesPage } from './features/policies/PoliciesPage';
import { SafetyEnginePage } from './features/safety/SafetyEnginePage';
import { SimulatorPage } from './features/simulator/SimulatorPage';
import { SystemHealthPage } from './features/system/SystemHealthPage';

export const AppRoutes: React.FC = () => (
  <Routes>
    <Route element={<Layout />}>
      <Route path="/" element={<CommandCenterPage />} />
      <Route path="/calls" element={<CallsPage />} />
      <Route path="/calls/:callId" element={<CallDetailPage />} />
      <Route path="/safety" element={<SafetyEnginePage />} />
      <Route path="/incidents" element={<IncidentsPage />} />
      <Route path="/simulator" element={<SimulatorPage />} />
      <Route path="/analytics" element={<AnalyticsPage />} />
      <Route path="/policies" element={<PoliciesPage />} />
      <Route path="/audit" element={<AuditPage />} />
      <Route path="/system" element={<SystemHealthPage />} />
    </Route>
  </Routes>
);

export const App: React.FC = () => (
  <AppProvider>
    <BrowserRouter>
      <AppRoutes />
    </BrowserRouter>
  </AppProvider>
);

export default App;
