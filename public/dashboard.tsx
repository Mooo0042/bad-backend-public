import React, { useState, useEffect } from 'react';
import { Music, Search, CheckCircle, XCircle, Clock, Trash2, LogOut, Users, Shield, AlertCircle } from 'lucide-react';

const API_BASE = window.location.origin;

const BeaDJApp = () => {
  const [view, setView] = useState('login');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [currentUser, setCurrentUser] = useState(null);
  const [sessionToken, setSessionToken] = useState(localStorage.getItem('dashboardSession'));
  
  const [searchQuery, setSearchQuery] = useState('');
  const [searchResults, setSearchResults] = useState([]);
  const [pendingSubmissions, setPendingSubmissions] = useState([]);
  const [approvedSubmissions, setApprovedSubmissions] = useState([]);
  const [blockedTracks, setBlockedTracks] = useState([]);
  const [mySubmissions, setMySubmissions] = useState([]);
  
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');
  const [trackInfoCache, setTrackInfoCache] = useState({});

  // Check session on mount
  useEffect(() => {
    if (sessionToken) {
      checkSession();
    }
  }, []);

  // API helper
  const apiCall = async (url, options = {}) => {
    const headers = {
      'Content-Type': 'application/json',
      ...options.headers
    };

    if (sessionToken) {
      headers['Authorization'] = `Bearer ${sessionToken}`;
    }

    const res = await fetch(`${API_BASE}${url}`, {
      ...options,
      headers
    });

    if (res.status === 401) {
      logout();
      throw new Error('Session expired');
    }

    return res;
  };

  const checkSession = async () => {
    try {
      const res = await apiCall('/dashboard/verify');
      if (res.ok) {
        const data = await res.json();
        setCurrentUser(data.user);
        setView(data.user.isAdmin ? 'admin' : 'user');
        if (data.user.isAdmin) {
          loadAdminData();
        } else {
          loadUserData();
        }
      } else {
        logout();
      }
    } catch (e) {
      logout();
    }
  };

  const login = async () => {
    if (!username || !password) {
      setError('Please enter username and password');
      return;
    }

    setError('');
    setLoading(true);

    try {
      const res = await fetch(`${API_BASE}/dashboard/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password })
      });

      if (res.ok) {
        const data = await res.json();
        setSessionToken(data.token);
        localStorage.setItem('dashboardSession', data.token);
        setCurrentUser(data.user);
        setView(data.user.isAdmin ? 'admin' : 'user');
        setUsername('');
        setPassword('');
        
        if (data.user.isAdmin) {
          loadAdminData();
        } else {
          loadUserData();
        }
      } else {
        const errorData = await res.json();
        setError(errorData.error || 'Login failed');
      }
    } catch (e) {
      setError('Network error: ' + e.message);
    } finally {
      setLoading(false);
    }
  };

  const logout = () => {
    localStorage.removeItem('dashboardSession');
    setSessionToken(null);
    setCurrentUser(null);
    setView('login');
    setPendingSubmissions([]);
    setApprovedSubmissions([]);
    setMySubmissions([]);
  };

  const loadUserData = async () => {
    try {
      const [pendingRes, approvedRes] = await Promise.all([
        apiCall('/pending'),
        apiCall('/approved')
      ]);

      if (pendingRes.ok && approvedRes.ok) {
        const pending = await pendingRes.json();
        const approved = await approvedRes.json();
        
        // Filter my submissions
        const my = [...pending, ...approved].filter(s => 
          s.user === currentUser?.username
        );
        setMySubmissions(my);
      }
    } catch (e) {
      console.error('Error loading user data:', e);
    }
  };

  const loadAdminData = async () => {
    try {
      const [pendingRes, approvedRes, blockedRes] = await Promise.all([
        apiCall('/admin/pending'),
        apiCall('/admin/approved'),
        apiCall('/admin/blocked')
      ]);

      if (pendingRes.ok) {
        const pending = await pendingRes.json();
        setPendingSubmissions(pending);
        
        // Load track info for pending
        pending.forEach(sub => loadTrackInfo(sub.link));
      }
      
      if (approvedRes.ok) {
        const approved = await approvedRes.json();
        setApprovedSubmissions(approved);
      }
      
      if (blockedRes.ok) {
        const blocked = await blockedRes.json();
        setBlockedTracks(blocked);
      }
    } catch (e) {
      console.error('Error loading admin data:', e);
    }
  };

  const loadTrackInfo = async (link) => {
    if (trackInfoCache[link]) return;

    try {
      const res = await apiCall(`/admin/track-info?link=${encodeURIComponent(link)}`);
      if (res.ok) {
        const info = await res.json();
        setTrackInfoCache(prev => ({ ...prev, [link]: info }));
      }
    } catch (e) {
      console.error('Error loading track info:', e);
    }
  };

  const searchTracks = async () => {
    if (!searchQuery.trim()) return;
    
    setLoading(true);
    setError('');
    
    try {
      const res = await fetch(`${API_BASE}/search-tracks?q=${encodeURIComponent(searchQuery)}&limit=10`);
      
      if (res.ok) {
        const tracks = await res.json();
        setSearchResults(tracks);
      } else {
        setError('Search failed');
        setSearchResults([]);
      }
    } catch (e) {
      setError('Network error');
      setSearchResults([]);
    } finally {
      setLoading(false);
    }
  };

  const submitTrack = async (track) => {
    setLoading(true);
    setError('');
    setSuccess('');

    try {
      const res = await fetch(`${API_BASE}/submit`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          user: currentUser.username,
          link: track.spotify_url
        })
      });

      if (res.ok) {
        setSuccess('Song submitted successfully!');
        setSearchResults([]);
        setSearchQuery('');
        loadUserData();
        
        setTimeout(() => setSuccess(''), 3000);
      } else {
        const errorData = await res.json();
        setError(errorData.error || 'Submission failed');
      }
    } catch (e) {
      setError('Network error');
    } finally {
      setLoading(false);
    }
  };

  const approveSubmission = async (submission) => {
    setLoading(true);
    setError('');

    try {
      const res = await apiCall(`/admin/approve/${submission.id}`, {
        method: 'POST'
      });

      if (res.ok) {
        setSuccess('Song approved!');
        loadAdminData();
        setTimeout(() => setSuccess(''), 3000);
      } else {
        const errorData = await res.json();
        setError(errorData.error || 'Approval failed');
      }
    } catch (e) {
      setError('Network error');
    } finally {
      setLoading(false);
    }
  };

  const rejectSubmission = async (link) => {
    setLoading(true);
    setError('');

    try {
      const res = await apiCall('/admin/block', {
        method: 'POST',
        body: JSON.stringify({ link })
      });

      if (res.ok) {
        setSuccess('Song rejected and blocked');
        loadAdminData();
        setTimeout(() => setSuccess(''), 3000);
      } else {
        const errorData = await res.json();
        setError(errorData.error || 'Rejection failed');
      }
    } catch (e) {
      setError('Network error');
    } finally {
      setLoading(false);
    }
  };

  const formatDuration = (ms) => {
    const minutes = Math.floor(ms / 60000);
    const seconds = Math.floor((ms % 60000) / 1000);
    return `${minutes}:${seconds.toString().padStart(2, '0')}`;
  };

  // Login View
  if (view === 'login') {
    return (
      <div className="min-h-screen bg-gradient-to-br from-purple-900 via-blue-900 to-black flex items-center justify-center p-4">
        <div className="bg-gray-900 rounded-2xl shadow-2xl p-8 w-full max-w-md border border-gray-800">
          <div className="flex items-center justify-center mb-8">
            <Music className="w-12 h-12 text-purple-500 mr-3" />
            <h1 className="text-4xl font-bold text-white">beaDJ</h1>
          </div>
          <p className="text-gray-400 text-center mb-8">Song Suggestion System</p>
          
          {error && (
            <div className="mb-4 p-3 bg-red-900 bg-opacity-50 border border-red-600 rounded-lg text-red-200 text-sm">
              {error}
            </div>
          )}
          
          <div className="space-y-4">
            <input
              type="text"
              placeholder="Username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              onKeyPress={(e) => e.key === 'Enter' && login()}
              className="w-full px-4 py-3 bg-gray-800 border border-gray-700 rounded-lg text-white placeholder-gray-500 focus:outline-none focus:border-purple-500"
            />
            <input
              type="password"
              placeholder="Password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              onKeyPress={(e) => e.key === 'Enter' && login()}
              className="w-full px-4 py-3 bg-gray-800 border border-gray-700 rounded-lg text-white placeholder-gray-500 focus:outline-none focus:border-purple-500"
            />
            <button
              onClick={login}
              disabled={loading}
              className="w-full bg-gradient-to-r from-purple-600 to-blue-600 hover:from-purple-700 hover:to-blue-700 text-white font-semibold py-3 rounded-lg transition-all disabled:opacity-50"
            >
              {loading ? 'Logging in...' : 'Login'}
            </button>
          </div>
        </div>
      </div>
    );
  }

  // User View
  if (view === 'user') {
    return (
      <div className="min-h-screen bg-gradient-to-br from-purple-900 via-blue-900 to-black p-4">
        <div className="max-w-4xl mx-auto">
          {/* Header */}
          <div className="bg-gray-900 rounded-2xl shadow-xl p-6 mb-6 border border-gray-800">
            <div className="flex items-center justify-between">
              <div className="flex items-center">
                <Music className="w-8 h-8 text-purple-500 mr-3" />
                <div>
                  <h1 className="text-2xl font-bold text-white">beaDJ</h1>
                  <p className="text-gray-400 text-sm">Song Suggestions</p>
                </div>
              </div>
              <div className="flex items-center gap-4">
                <div className="text-right">
                  <p className="text-sm text-gray-400">Logged in as</p>
                  <p className="text-white font-semibold">{currentUser?.username}</p>
                </div>
                <button
                  onClick={logout}
                  className="p-2 bg-gray-800 hover:bg-gray-700 rounded-lg transition-colors"
                >
                  <LogOut className="w-5 h-5 text-gray-400" />
                </button>
              </div>
            </div>
          </div>

          {/* Messages */}
          {error && (
            <div className="mb-4 p-4 bg-red-900 bg-opacity-50 border border-red-600 rounded-lg text-red-200 flex items-center gap-2">
              <AlertCircle className="w-5 h-5" />
              {error}
            </div>
          )}
          {success && (
            <div className="mb-4 p-4 bg-green-900 bg-opacity-50 border border-green-600 rounded-lg text-green-200 flex items-center gap-2">
              <CheckCircle className="w-5 h-5" />
              {success}
            </div>
          )}

          {/* Search Section */}
          <div className="bg-gray-900 rounded-2xl shadow-xl p-6 mb-6 border border-gray-800">
            <h2 className="text-xl font-bold text-white mb-4">Suggest a Song</h2>
            <div className="flex gap-2">
              <input
                type="text"
                placeholder="Search for songs on Spotify..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                onKeyPress={(e) => e.key === 'Enter' && searchTracks()}
                className="flex-1 px-4 py-3 bg-gray-800 border border-gray-700 rounded-lg text-white placeholder-gray-500 focus:outline-none focus:border-purple-500"
              />
              <button
                onClick={searchTracks}
                disabled={loading}
                className="px-6 py-3 bg-gradient-to-r from-purple-600 to-blue-600 hover:from-purple-700 hover:to-blue-700 text-white font-semibold rounded-lg transition-all disabled:opacity-50"
              >
                <Search className="w-5 h-5" />
              </button>
            </div>

            {/* Search Results */}
            {searchResults.length > 0 && (
              <div className="mt-4 space-y-2">
                <p className="text-gray-400 text-sm mb-2">Search Results ({searchResults.length})</p>
                {searchResults.map((track) => (
                  <div key={track.id} className="bg-gray-800 rounded-lg p-4 flex items-center justify-between hover:bg-gray-750 transition-colors">
                    <div className="flex items-center gap-4 flex-1">
                      {track.image ? (
                        <img src={track.image} alt={track.name} className="w-12 h-12 rounded" />
                      ) : (
                        <div className="w-12 h-12 bg-gray-700 rounded flex items-center justify-center">
                          <Music className="w-6 h-6 text-gray-500" />
                        </div>
                      )}
                      <div className="flex-1 min-w-0">
                        <p className="text-white font-semibold truncate">
                          {track.name}
                          {track.explicit && (
                            <span className="ml-2 px-2 py-0.5 bg-red-600 text-white text-xs rounded">E</span>
                          )}
                        </p>
                        <p className="text-gray-400 text-sm truncate">{track.artist}</p>
                        <p className="text-gray-500 text-xs truncate">{track.album}</p>
                      </div>
                      <span className="text-gray-500 text-sm">{formatDuration(track.duration_ms)}</span>
                    </div>
                    <button
                      onClick={() => submitTrack(track)}
                      disabled={loading}
                      className="ml-4 px-4 py-2 bg-green-600 hover:bg-green-700 text-white rounded-lg transition-colors disabled:opacity-50"
                    >
                      Submit
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* My Submissions */}
          <div className="bg-gray-900 rounded-2xl shadow-xl p-6 border border-gray-800">
            <h2 className="text-xl font-bold text-white mb-4">My Submissions</h2>
            {mySubmissions.length === 0 ? (
              <p className="text-gray-500 text-center py-8">No submissions yet. Search for a song above to get started!</p>
            ) : (
              <div className="space-y-2">
                {mySubmissions.map((submission) => (
                  <div key={submission.id} className="bg-gray-800 rounded-lg p-4 flex items-center justify-between">
                    <div className="flex items-center gap-4 flex-1">
                      <div className="w-12 h-12 bg-gray-700 rounded flex items-center justify-center">
                        <Music className="w-6 h-6 text-gray-500" />
                      </div>
                      <div className="flex-1 min-w-0">
                        <p className="text-white font-semibold truncate">{submission.link}</p>
                        <p className="text-gray-400 text-sm">
                          Submitted {new Date(submission.id).toLocaleString()}
                        </p>
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      {submission.approved ? (
                        <span className="px-3 py-1 bg-green-600 text-white text-sm rounded-full flex items-center gap-1">
                          <CheckCircle className="w-4 h-4" />
                          Approved
                        </span>
                      ) : (
                        <span className="px-3 py-1 bg-yellow-600 text-white text-sm rounded-full flex items-center gap-1">
                          <Clock className="w-4 h-4" />
                          Pending
                        </span>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    );
  }

  // Admin View
  if (view === 'admin') {
    return (
      <div className="min-h-screen bg-gradient-to-br from-purple-900 via-blue-900 to-black p-4">
        <div className="max-w-6xl mx-auto">
          {/* Header */}
          <div className="bg-gray-900 rounded-2xl shadow-xl p-6 mb-6 border border-gray-800">
            <div className="flex items-center justify-between">
              <div className="flex items-center">
                <Shield className="w-8 h-8 text-purple-500 mr-3" />
                <div>
                  <h1 className="text-2xl font-bold text-white">Admin Dashboard</h1>
                  <p className="text-gray-400 text-sm">Manage Song Suggestions</p>
                </div>
              </div>
              <div className="flex items-center gap-4">
                <div className="text-right">
                  <p className="text-sm text-gray-400">Logged in as</p>
                  <p className="text-white font-semibold">{currentUser?.username}</p>
                </div>
                <button
                  onClick={logout}
                  className="p-2 bg-gray-800 hover:bg-gray-700 rounded-lg transition-colors"
                >
                  <LogOut className="w-5 h-5 text-gray-400" />
                </button>
              </div>
            </div>

            {/* Stats */}
            <div className="grid grid-cols-3 gap-4 mt-6">
              <div className="bg-yellow-600 bg-opacity-20 border border-yellow-600 rounded-lg p-4">
                <p className="text-yellow-400 text-sm">Pending</p>
                <p className="text-white text-3xl font-bold">{pendingSubmissions.length}</p>
              </div>
              <div className="bg-green-600 bg-opacity-20 border border-green-600 rounded-lg p-4">
                <p className="text-green-400 text-sm">Approved</p>
                <p className="text-white text-3xl font-bold">{approvedSubmissions.length}</p>
              </div>
              <div className="bg-red-600 bg-opacity-20 border border-red-600 rounded-lg p-4">
                <p className="text-red-400 text-sm">Blocked</p>
                <p className="text-white text-3xl font-bold">{blockedTracks.length}</p>
              </div>
            </div>
          </div>

          {/* Messages */}
          {error && (
            <div className="mb-4 p-4 bg-red-900 bg-opacity-50 border border-red-600 rounded-lg text-red-200 flex items-center gap-2">
              <AlertCircle className="w-5 h-5" />
              {error}
            </div>
          )}
          {success && (
            <div className="mb-4 p-4 bg-green-900 bg-opacity-50 border border-green-600 rounded-lg text-green-200 flex items-center gap-2">
              <CheckCircle className="w-5 h-5" />
              {success}
            </div>
          )}

          {/* Pending Submissions */}
          <div className="bg-gray-900 rounded-2xl shadow-xl p-6 mb-6 border border-gray-800">
            <h2 className="text-xl font-bold text-white mb-4 flex items-center gap-2">
              <Clock className="w-6 h-6 text-yellow-500" />
              Pending Submissions
            </h2>
            {pendingSubmissions.length === 0 ? (
              <p className="text-gray-500 text-center py-8">No pending submissions</p>
            ) : (
              <div className="space-y-3">
                {pendingSubmissions.map((submission) => {
                  const trackInfo = trackInfoCache[submission.link];
                  return (
                    <div key={submission.id} className="bg-gray-800 rounded-lg p-4 hover:bg-gray-750 transition-colors">
                      <div className="flex items-center gap-4 mb-3">
                        {trackInfo?.image ? (
                          <img src={trackInfo.image} alt={trackInfo.name} className="w-16 h-16 rounded" />
                        ) : (
                          <div className="w-16 h-16 bg-gray-700 rounded flex items-center justify-center">
                            <Music className="w-8 h-8 text-gray-500" />
                          </div>
                        )}
                        <div className="flex-1 min-w-0">
                          {trackInfo ? (
                            <>
                              <p className="text-white font-semibold text-lg">
                                {trackInfo.name}
                                {trackInfo.explicit && (
                                  <span className="ml-2 px-2 py-0.5 bg-red-600 text-white text-xs rounded">E</span>
                                )}
                              </p>
                              <p className="text-gray-400">{trackInfo.artist}</p>
                              <p className="text-gray-500 text-sm">{trackInfo.album} • {formatDuration(trackInfo.duration_ms)}</p>
                            </>
                          ) : (
                            <>
                              <p className="text-white font-semibold text-sm truncate">{submission.link}</p>
                              <p className="text-gray-500 text-xs">Loading track info...</p>
                            </>
                          )}
                        </div>
                      </div>
                      <div className="flex items-center justify-between">
                        <div className="text-sm text-gray-400">
                          Suggested by <span className="text-purple-400 font-semibold">{submission.user}</span>
                          <span className="text-gray-600 ml-2">• {new Date(submission.id).toLocaleString()}</span>
                        </div>
                        <div className="flex gap-2">
                          <button
                            onClick={() => approveSubmission(submission)}
                            disabled={loading}
                            className="px-4 py-2 bg-green-600 hover:bg-green-700 text-white rounded-lg transition-colors flex items-center gap-2 disabled:opacity-50"
                          >
                            <CheckCircle className="w-4 h-4" />
                            Approve
                          </button>
                          <button
                            onClick={() => rejectSubmission(submission.link)}
                            disabled={loading}
                            className="px-4 py-2 bg-red-600 hover:bg-red-700 text-white rounded-lg transition-colors flex items-center gap-2 disabled:opacity-50"
                          >
                            <XCircle className="w-4 h-4" />
                            Reject
                          </button>
                        </div>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          {/* Approved Submissions */}
          <div className="bg-gray-900 rounded-2xl shadow-xl p-6 border border-gray-800">
            <h2 className="text-xl font-bold text-white mb-4 flex items-center gap-2">
              <CheckCircle className="w-6 h-6 text-green-500" />
              Approved Submissions
            </h2>
            {approvedSubmissions.length === 0 ? (
              <p className="text-gray-500 text-center py-8">No approved submissions yet</p>
            ) : (
              <div className="space-y-2">
                {approvedSubmissions.map((submission) => (
                  <div key={submission.id} className="bg-gray-800 bg-opacity-50 rounded-lg p-4 flex items-center gap-4">
                    <div className="w-12 h-12 bg-gray-700 rounded flex items-center justify-center">
                      <Music className="w-6 h-6 text-gray-500" />
                    </div>
                    <div className="flex-1 min-w-0">
                      <p className="text-white font-semibold truncate text-sm">{submission.link}</p>
                      <p className="text-gray-400 text-xs">
                        Suggested by {submission.user} • {new Date(submission.id).toLocaleString()}
                      </p>
                    </div>
                    <span className="px-3 py-1 bg-green-600 text-white text-sm rounded-full whitespace-nowrap">
                      ✓ Approved
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    );
  }

  return null;
};

export default BeaDJApp;
