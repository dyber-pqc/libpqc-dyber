% libpqc-dyber - Post-Quantum Cryptography Library
% Copyright (c) 2024-2026 Dyber, Inc.
% SPDX-License-Identifier: Apache-2.0 OR MIT
%
% Build the pqc_mex gateway (MATLAB or GNU Octave) into this directory.
%
% Usage:
%   build_mex                        % see the defaults below
%   build_mex(prefix)                % libpqc installed under prefix
%   build_mex(includeDirs, libDir)   % explicit (cell array of include dirs)
%
% Defaults: an in-tree CMake build in <repo>/build (headers from
% <repo>/include plus the generated <repo>/build/include) if there is one,
% else an installed libpqc under /usr/local.

function build_mex(varargin)
    here = fileparts(mfilename('fullpath'));
    repo = fullfile(here, '..', '..', '..');

    if nargin >= 2
        incs = varargin{1};
        if ischar(incs), incs = {incs}; end
        libdir = varargin{2};
    elseif nargin == 1
        incs = {fullfile(varargin{1}, 'include')};
        libdir = fullfile(varargin{1}, 'lib');
    elseif exist(fullfile(repo, 'build', 'include', 'pqc', 'pqc_config.h'), 'file')
        incs = {fullfile(repo, 'include'), fullfile(repo, 'build', 'include')};
        libdir = fullfile(repo, 'build');
        if ispc && exist(fullfile(libdir, 'Release'), 'dir')
            libdir = fullfile(libdir, 'Release');
        end
    else
        incs = {'/usr/local/include'};
        libdir = '/usr/local/lib';
    end

    is_octave = exist('OCTAVE_VERSION', 'builtin') ~= 0;
    src = fullfile(here, 'pqc_mex.c');
    args = {};
    for i = 1:numel(incs)
        args{end + 1} = ['-I' incs{i}]; %#ok<AGROW>
    end
    args = [args, {['-L' libdir], '-lpqc'}];

    fprintf('Building pqc_mex (%s)\n', ternary(is_octave, 'Octave', 'MATLAB'));
    fprintf('  include: %s\n', strjoin(incs, ', '));
    fprintf('  lib:     %s\n', libdir);

    if is_octave
        mex(args{:}, src, '-o', fullfile(here, ['pqc_mex.' mexext()]));
    else
        if ~ispc
            % Find libpqc at run time where it was found at link time.
            args{end + 1} = ['LDFLAGS=$LDFLAGS -Wl,-rpath,' libdir];
        end
        mex(args{:}, '-outdir', here, src);
    end
    fprintf('Build complete: %s\n', fullfile(here, ['pqc_mex.' mexext()]));
end

function out = ternary(c, a, b)
    if c, out = a; else, out = b; end
end
