import { useState } from 'react';
import DashboardView from '@/views/DashboardView';
import AlertsView from '@/views/AlertsView';
import IncidentsView from '@/views/IncidentsView';
import DetectionIndexView from '@/views/DetectionIndexView';
import EventStreamView from '@/views/EventStreamView';
import IntelView from '@/views/IntelView';
import PlaybookView from '@/views/PlaybookView';
import { AppShell } from '@/components/ui';

export default function App() {
  const [view, setView] = useState('dashboard');
  return (
    <AppShell active={view} onNavigate={setView}>
      {view === 'dashboard' && <DashboardView onNavigate={setView} />}
      {view === 'alerts' && <AlertsView />}
      {view === 'incidents' && <IncidentsView />}
      {view === 'detections' && <DetectionIndexView />}
      {view === 'events' && <EventStreamView />}
      {view === 'intel' && <IntelView />}
      {view === 'playbook' && <PlaybookView />}
    </AppShell>
  );
}
